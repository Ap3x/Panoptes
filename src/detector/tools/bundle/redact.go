package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// The redactor keeps secrets and host identity out of a bundle while leaving the events usable
// for rule tuning: field names, numbers (Seq, PIDs, flags) and the structure of every string
// are kept, and only the secret part of a string is replaced. Secret redaction cannot be turned
// off. Pseudonymizing user and computer names can, with -keep-names, for a bundle that stays
// in the lab.

const redacted = "[REDACTED]"

type secretPattern struct {
	name string
	re   *regexp.Regexp
	// repl is the regexp replacement; groups the pattern keeps (a flag, a key name) are put
	// back around the redacted value
	repl string
}

// secretPatterns are matched against every string value of every event. They target command
// lines, registry data, paths and URLs. The flag or key name is kept so rules that look for it
// (encoded_powershell, LOLBAS tokens) still see it; only the value goes.
var secretPatterns = []secretPattern{
	{"private_key", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`), redacted},
	{"url_credentials", regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@"']+:[^/\s@"']+@`), "${1}" + redacted + "@"},
	{"authorization_header", regexp.MustCompile(`(?i)\b(authorization\s*:\s*(?:bearer|basic|digest|negotiate|ntlm)\s+)[^\s"']+`), "${1}" + redacted},
	{"bearer_token", regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}`), "${1}" + redacted},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), redacted},
	{"aws_access_key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), redacted},
	{"github_token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})\b`), redacted},
	{"slack_token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`), redacted},
	{"azure_key", regexp.MustCompile(`(?i)\b(AccountKey|SharedAccessKey|SharedAccessSignature)=[^;&\s"']+`), "${1}=" + redacted},
	{"url_signature", regexp.MustCompile(`(?i)([?&](?:sig|signature|token|access_token|api_key|apikey|key|code|password)=)[^&\s"']+`), "${1}" + redacted},
	// key=value and key: value, as in connection strings, config arguments and env assignments
	{"key_value", regexp.MustCompile(`(?i)\b((?:password|passwd|pwd|passphrase|secret|client_?secret|token|access_?token|refresh_?token|api_?key|access_?key|secret_?key|auth_?key|private_?key)\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s;&"',]+)`), "${1}" + redacted},
	// -Password x, --token=x, /p:x, -pass x ... (a lone -p is left alone: too many tools use it)
	{"cmdline_flag", regexp.MustCompile(`(?i)((?:^|\s)(?:--?|/)(?:password|passwd|pwd|pass|passphrase|secret|clientsecret|client-secret|token|apikey|api-key|accesskey|access-key|secretkey|credential|creds|hashes|aes256|aes128|rc4|ntlm|ticket|key)(?:\s+|[:=]))("[^"]*"|'[^']*'|[^\s"']+)`), "${1}" + redacted},
	// /p:x and -p:x. A value with = in it is an msbuild-style property (/p:Configuration=Release)
	{"cmdline_p_flag", regexp.MustCompile(`(?i)((?:^|\s)[-/]p[:=])("[^"]*"|'[^']*'|[^\s"'=]+)(\s|$)`), "${1}" + redacted + "${3}"},
	// sqlcmd/osql/bcp -P x (capital P; lower-case -p is something else there)
	{"sql_password", regexp.MustCompile(`((?i:\b(?:sqlcmd|osql|bcp)(?:\.exe)?)\b.*?\s-P\s*)("[^"]*"|[^\s"]+)`), "${1}" + redacted},
	// schtasks /rp x, psexec -p x, net use/user with a password after the user
	{"cmdline_rp_flag", regexp.MustCompile(`(?i)(\bschtasks(?:\.exe)?\b.*?\s/rp\s+)("[^"]*"|[^\s"]+)`), "${1}" + redacted},
	{"psexec_password", regexp.MustCompile(`(?i)(\bpsexec(?:64)?(?:\.exe)?\b.*?\s-p\s+)("[^"]*"|[^\s"]+)`), "${1}" + redacted},
	{"net_user_password", regexp.MustCompile(`(?i)(\bnet1?(?:\.exe)?"?\s+user\s+(?:"[^"]+"|[^\s/"]+)\s+)("[^"]*"|[^\s/"*][^\s"]*)`), "${1}" + redacted},
	{"net_use_password", regexp.MustCompile(`(?i)(\bnet1?(?:\.exe)?"?\s+use\b.*?\s/u(?:ser)?:\S+\s+)("[^"]*"|[^\s/"*][^\s"]*)`), "${1}" + redacted},
	{"securestring", regexp.MustCompile(`(?i)(ConvertTo-SecureString\s+(?:-String\s+)?)("[^"]*"|'[^']*'|[^\s"']+)`), "${1}" + redacted},
}

// secretValueName matches registry value names whose data is a secret (Winlogon's
// DefaultPassword, app settings named *Token*, ...). Their Data and DataHex are dropped.
var secretValueName = regexp.MustCompile(`(?i)(passw|pwd|secret|token|apikey|api_key|credential|privatekey|private_key)`)

// secretKeyPath matches registry keys that hold credentials by design.
var secretKeyPath = regexp.MustCompile(`(?i)\\(SECURITY\\Policy\\Secrets|SAM\\Domains)\\`)

// usersPath finds the user name in a profile path, in DOS and NT form.
var usersPath = regexp.MustCompile(`(?i)(\\Users\\)([^\\/"*?<>|:]+)`)

// Profiles that are not people
var builtinProfiles = map[string]bool{
	"public": true, "default": true, "default user": true, "all users": true, "defaultapppool": true,
}

type hostName struct {
	re   *regexp.Regexp
	repl string
}

// newHostName matches name as a whole word (not inside a longer name), so a short computer
// name does not replace part of an unrelated word
func newHostName(name, repl string) hostName {
	return hostName{re: regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_-])` + regexp.QuoteMeta(name) + `($|[^A-Za-z0-9_-])`), repl: repl}
}

type redactor struct {
	pseudonymize bool
	hostNames    []hostName        // computer and domain names to replace
	users        map[string]string // lower-case user name -> pseudonym
	userOrder    []string
	Hits         map[string]int // pattern name -> number of values redacted
}

func newRedactor(pseudonymize bool, computerName, domainName string) *redactor {
	r := &redactor{pseudonymize: pseudonymize, users: map[string]string{}, Hits: map[string]int{}}
	if pseudonymize {
		if len(computerName) >= 2 {
			r.hostNames = append(r.hostNames, newHostName(computerName, "HOST"))
		}
		d := strings.ToUpper(domainName)
		if len(domainName) >= 2 && !strings.EqualFold(domainName, computerName) &&
			d != "WORKGROUP" && d != "NT AUTHORITY" && d != "BUILTIN" {
			r.hostNames = append(r.hostNames, newHostName(domainName, "DOMAIN"))
		}
	}
	return r
}

func (r *redactor) userPseudonym(name string) string {
	key := strings.ToLower(name)
	if p, ok := r.users[key]; ok {
		return p
	}
	p := fmt.Sprintf("user%d", len(r.users)+1)
	r.users[key] = p
	r.userOrder = append(r.userOrder, key)
	return p
}

// String redacts one string value.
func (r *redactor) String(s string) string {
	for _, p := range secretPatterns {
		if !p.re.MatchString(s) {
			continue
		}
		n := len(p.re.FindAllStringIndex(s, -1))
		s = p.re.ReplaceAllString(s, p.repl)
		r.Hits[p.name] += n
	}
	if !r.pseudonymize {
		return s
	}
	s = usersPath.ReplaceAllStringFunc(s, func(m string) string {
		sub := usersPath.FindStringSubmatch(m)
		if builtinProfiles[strings.ToLower(sub[2])] || strings.HasPrefix(sub[2], "[") {
			return m
		}
		r.Hits["user_name"]++
		return sub[1] + r.userPseudonym(sub[2])
	})
	for _, h := range r.hostNames {
		if h.re.MatchString(s) {
			r.Hits["host_name"]++
			// The pattern consumes the delimiter after a match, so run it until it settles
			for prev := ""; prev != s; {
				prev = s
				s = h.re.ReplaceAllString(s, "${1}"+h.repl+"${2}")
			}
		}
	}
	return s
}

// Line redacts one NDJSON event line, keeping its key order (Event first) and its numbers
// exactly as written. It returns the line unchanged when nothing in it needed redacting.
func (r *redactor) Line(raw []byte, fields map[string]any) ([]byte, error) {
	drop := r.droppedFields(fields)
	var out bytes.Buffer
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	changed, err := r.rewrite(dec, &out, drop, 0)
	if err != nil {
		return nil, err
	}
	if !changed {
		return raw, nil
	}
	return out.Bytes(), nil
}

// droppedFields are the top-level fields of an event whose whole value is a secret.
func (r *redactor) droppedFields(fields map[string]any) map[string]bool {
	if eventName(fields) != "RegistrySetValue" {
		return nil
	}
	name, _ := fields["ValueName"].(string)
	key, _ := fields["Key"].(string)
	if !secretValueName.MatchString(name) && !secretKeyPath.MatchString(key+`\`) {
		return nil
	}
	r.Hits["registry_secret_value"]++
	return map[string]bool{"Data": true, "DataHex": true}
}

// rewrite copies one JSON value from dec to out, redacting strings. depth 0 is the event
// object, whose fields named in drop are replaced whole. Returns whether anything changed.
func (r *redactor) rewrite(dec *json.Decoder, out *bytes.Buffer, drop map[string]bool, depth int) (bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	switch t := tok.(type) {
	case json.Delim:
		changed := false
		switch t {
		case '{':
			out.WriteByte('{')
			for first := true; dec.More(); first = false {
				if !first {
					out.WriteByte(',')
				}
				kt, err := dec.Token()
				if err != nil {
					return false, err
				}
				key, _ := kt.(string)
				writeJSONString(out, key)
				out.WriteByte(':')
				if depth == 0 && drop[key] {
					var skip json.RawMessage
					if err := dec.Decode(&skip); err != nil {
						return false, err
					}
					writeJSONString(out, redacted)
					changed = true
					continue
				}
				c, err := r.rewrite(dec, out, nil, depth+1)
				if err != nil {
					return false, err
				}
				changed = changed || c
			}
			if _, err := dec.Token(); err != nil { // '}'
				return false, err
			}
			out.WriteByte('}')
		case '[':
			out.WriteByte('[')
			for first := true; dec.More(); first = false {
				if !first {
					out.WriteByte(',')
				}
				c, err := r.rewrite(dec, out, nil, depth+1)
				if err != nil {
					return false, err
				}
				changed = changed || c
			}
			if _, err := dec.Token(); err != nil { // ']'
				return false, err
			}
			out.WriteByte(']')
		}
		return changed, nil
	case string:
		s := r.String(t)
		writeJSONString(out, s)
		return s != t, nil
	case json.Number:
		out.WriteString(t.String())
	case bool:
		if t {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case nil:
		out.WriteString("null")
	}
	return false, nil
}

// writeJSONString writes s as a JSON string without escaping <, > and &, the way the
// service's nlohmann::json writes them.
func writeJSONString(out *bytes.Buffer, s string) {
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	enc.Encode(s)
	out.Truncate(out.Len() - 1) // Encode appends a newline
}

// JSONDocument redacts every string of a JSON document (the configuration), keeping its key
// order, and indents it.
func (r *redactor) JSONDocument(data []byte) ([]byte, error) {
	var out bytes.Buffer
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	dec.UseNumber()
	if _, err := r.rewrite(dec, &out, nil, 1); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data after the JSON document")
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, out.Bytes(), "", "    "); err != nil {
		return nil, err
	}
	indented.WriteByte('\n')
	return indented.Bytes(), nil
}

// Summary is the manifest's record of what was redacted. It names the rules that fired and
// how often, never the values.
func (r *redactor) Summary() map[string]any {
	hits := map[string]int{}
	total := 0
	for k, v := range r.Hits {
		hits[k] = v
		total += v
	}
	names := make([]string, 0, len(secretPatterns))
	for _, p := range secretPatterns {
		names = append(names, p.name)
	}
	sort.Strings(names)
	return map[string]any{
		"secrets":             "always redacted: values matching the patterns below are replaced with " + redacted + "; flag and key names are kept",
		"patterns":            names,
		"registry_secrets":    "RegistrySetValue Data/DataHex dropped for secret-like value names and LSA secret / SAM keys",
		"pseudonymized":       r.pseudonymize,
		"users_pseudonymized": len(r.users),
		"hits":                hits,
		"total_hits":          total,
		"excluded_sources": []string{
			"scan database", "quarantine", "registry", "environment variables",
			"credentials of any kind", "files other than the ones listed in files",
		},
	}
}
