package guard

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Sources says where to look (docs/M28-guard.md §3).
type Sources struct {
	Home  string   // the user's home; "" skips the home files
	Dirs  []string // repos: their .env and .env.* files
	Files []string // extra KEY=VALUE files
	// Env is a job's environment (snare ci): variables whose names look like secrets.
	Env map[string]string
	// Skip reports values that must not be guarded (Snare's own honey values).
	Skip func(value string) bool
}

// Problem is a file that couldn't be read or parsed: named in the scan output, never dropped.
type Problem struct {
	Path, Err string
}

// secretKey is the key-name pattern for KEY=VALUE files and environments.
var secretKey = regexp.MustCompile(`(?i)(KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|CREDENTIAL|AUTH|PRIVATE)`)

// ciNames are a CI job's own credentials, guarded whatever the pattern says.
var ciNames = map[string]bool{"GITHUB_TOKEN": true, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": true, "ACTIONS_RUNTIME_TOKEN": true}

// Scan reads every source and returns the secrets found, sorted by name.
func Scan(src Sources) ([]Secret, []Problem) {
	var out []Secret
	var problems []Problem
	cur := "" // the file being read, for Secret.Path
	add := func(name, value string) {
		value = strings.TrimSpace(value)
		if value == "" || src.Skip != nil && src.Skip(value) {
			return
		}
		out = append(out, Secret{Name: name, Value: value, Path: cur})
	}
	read := func(path string) (string, bool) {
		cur = ""
		b, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			return "", false
		}
		if err != nil {
			problems = append(problems, Problem{path, err.Error()})
			return "", false
		}
		cur = path
		return string(b), true
	}
	show := func(path string) string {
		if src.Home != "" {
			if rel, err := filepath.Rel(src.Home, path); err == nil && !strings.HasPrefix(rel, "..") {
				return "~/" + filepath.ToSlash(rel)
			}
		}
		return filepath.ToSlash(path)
	}

	for _, dir := range src.Dirs {
		matches, _ := filepath.Glob(filepath.Join(dir, ".env*"))
		sort.Strings(matches)
		for _, p := range matches {
			if fi, err := os.Stat(p); err != nil || fi.IsDir() || strings.HasSuffix(p, ".example") || strings.HasSuffix(p, ".sample") {
				continue
			}
			if s, ok := read(p); ok {
				for k, v := range keyValues(s) {
					if secretKey.MatchString(k) {
						add(filepath.Base(dir)+"/"+filepath.Base(p)+": "+k, v)
					}
				}
			}
		}
	}
	for _, p := range src.Files {
		if s, ok := read(p); ok {
			for k, v := range keyValues(s) {
				add(show(p)+": "+k, v)
			}
		}
	}
	if src.Home != "" {
		h := func(parts ...string) string { return filepath.Join(append([]string{src.Home}, parts...)...) }
		if s, ok := read(h(".aws", "credentials")); ok {
			for sec, kv := range ini(s) {
				for _, k := range []string{"aws_secret_access_key", "aws_session_token"} {
					if v, ok := kv[k]; ok {
						add(fmt.Sprintf("~/.aws/credentials [%s] %s", sec, k), v)
					}
				}
			}
		}
		if s, ok := read(h(".npmrc")); ok {
			for k, v := range keyValues(s) {
				if strings.HasSuffix(k, "_authToken") || strings.HasSuffix(k, "_password") {
					add("~/.npmrc "+k, v)
				}
			}
		}
		if s, ok := read(h(".netrc")); ok {
			f := strings.Fields(s)
			machine := ""
			for i := 0; i+1 < len(f); i++ {
				switch f[i] {
				case "machine":
					machine = f[i+1]
				case "password":
					add("~/.netrc "+machine+" password", f[i+1])
				}
			}
		}
		for _, p := range []string{h(".config", "gh", "hosts.yml"), h("AppData", "Roaming", "GitHub CLI", "hosts.yml")} {
			if s, ok := read(p); ok {
				host := ""
				for _, line := range strings.Split(s, "\n") {
					if !strings.HasPrefix(line, " ") && strings.HasSuffix(strings.TrimSpace(line), ":") {
						host = strings.TrimSuffix(strings.TrimSpace(line), ":")
					}
					if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && k == "oauth_token" {
						add("gh: "+host+" oauth_token", strings.Trim(strings.TrimSpace(v), `"'`))
					}
				}
			}
		}
		if s, ok := read(h(".docker", "config.json")); ok {
			var cfg struct {
				Auths map[string]struct {
					Auth string `json:"auth"`
				} `json:"auths"`
			}
			if err := json.Unmarshal([]byte(s), &cfg); err != nil {
				problems = append(problems, Problem{h(".docker", "config.json"), err.Error()})
			}
			for host, a := range cfg.Auths {
				if a.Auth == "" {
					continue
				}
				add("docker: "+host+" auth", a.Auth)
				if raw, err := base64.StdEncoding.DecodeString(a.Auth); err == nil {
					if _, pass, ok := strings.Cut(string(raw), ":"); ok {
						add("docker: "+host+" password", pass)
					}
				}
			}
		}
		if s, ok := read(h(".pypirc")); ok {
			for sec, kv := range ini(s) {
				if v, ok := kv["password"]; ok {
					add("~/.pypirc "+sec+" password", v)
				}
			}
		}
		keys, _ := filepath.Glob(h(".ssh", "id_*"))
		sort.Strings(keys)
		for _, p := range keys {
			if strings.HasSuffix(p, ".pub") {
				continue
			}
			if s, ok := read(p); ok && strings.Contains(s, "PRIVATE KEY-----") {
				for i, line := range strings.Split(s, "\n") {
					if line = strings.TrimSpace(line); len(line) >= 40 && !strings.HasPrefix(line, "-----") {
						add(fmt.Sprintf("%s (line %d)", show(p), i+1), line)
					}
				}
			}
		}
	}
	cur = ""
	envNames := make([]string, 0, len(src.Env))
	for k := range src.Env {
		envNames = append(envNames, k)
	}
	sort.Strings(envNames)
	for _, k := range envNames {
		if ciNames[k] || secretKey.MatchString(k) {
			add("env "+k, src.Env[k])
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, problems
}

// keyValues parses KEY=VALUE lines: comments, blank lines and an "export " prefix are
// allowed; quotes around the value are removed.
func keyValues(s string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		out[strings.TrimSpace(k)] = v
	}
	return out
}

// ini parses [section] key = value files.
func ini(s string) map[string]map[string]string {
	out := map[string]map[string]string{}
	sec := ""
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			if out[sec] == nil {
				out[sec] = map[string]string{}
			}
			out[sec][strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}
