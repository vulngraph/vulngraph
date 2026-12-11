package iac

import (
	"net/url"
	"regexp"
	"strings"
)

// Dockerfile rules. Each judges only what the file itself says: a value that
// comes from a build argument the file does not set (FROM ${BASE}) is
// unknown, and no rule fires on it.
const (
	ruleDockerRoot          = "iac-docker-runs-as-root"
	ruleDockerAddURL        = "iac-docker-add-remote-url"
	ruleDockerUnpinnedBase  = "iac-docker-unpinned-base-image"
	ruleDockerPipeToShell   = "iac-docker-pipe-to-shell"
	ruleDockerSecretEnv     = "iac-docker-secret-in-env"
	ruleDockerSecretLiteral = "iac-docker-hardcoded-credential"
	ruleDockerInsecureTLS   = "iac-docker-tls-verification-disabled"
)

// dockerInstruction is one logical instruction: continuation lines joined.
type dockerInstruction struct {
	cmd  string // upper-cased keyword, e.g. "RUN"
	args string
	line int
}

// parseDockerfile splits a Dockerfile into instructions, joining backslash
// continuations and dropping comments and heredoc bodies.
func parseDockerfile(content string) []dockerInstruction {
	var out []dockerInstruction
	var cur strings.Builder
	start := 0
	heredoc := ""
	for i, raw := range strings.Split(content, "\n") {
		line := strings.TrimRight(raw, "\r")
		if heredoc != "" {
			if strings.TrimSpace(line) == heredoc {
				heredoc = ""
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if cur.Len() == 0 && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if cur.Len() == 0 {
			start = i + 1
		}
		continued := strings.HasSuffix(trimmed, "\\")
		cur.WriteString(strings.TrimSuffix(trimmed, "\\"))
		cur.WriteString(" ")
		if continued {
			continue
		}
		text := strings.TrimSpace(cur.String())
		cur.Reset()
		cmd, args, _ := strings.Cut(text, " ")
		ins := dockerInstruction{cmd: strings.ToUpper(cmd), args: strings.TrimSpace(args), line: start}
		if m := heredocStart.FindStringSubmatch(ins.args); m != nil {
			heredoc = m[1]
		}
		out = append(out, ins)
	}
	return out
}

var heredocStart = regexp.MustCompile(`<<-?["']?([A-Za-z_][A-Za-z0-9_]*)["']?`)

// ScanDockerfile runs the Dockerfile rules over one file.
func ScanDockerfile(path, content string) []Issue {
	ins := parseDockerfile(content)
	issue := func(rule, title, sev string, line int, detail, fix string) Issue {
		return Issue{RuleID: rule, Title: title, Severity: sev, Resource: path, File: path, Line: line, Detail: detail, Fix: fix}
	}
	var out []Issue
	// stageUser is each named stage's effective USER, inherited by a stage
	// built FROM it; "" when the stage never set one.
	stageUser := map[string]string{}
	stageAlias := ""
	var cur struct {
		from, userLine int
		user, base     string
		inherited      bool
	}
	for _, in := range ins {
		switch in.cmd {
		case "ARG":
			name, def, hasDef := strings.Cut(in.args, "=")
			name = strings.TrimSpace(name)
			if secretName(name) && hasDef && strings.TrimSpace(def) != "" {
				out = append(out, issue(ruleDockerSecretEnv, "Dockerfile bakes a credential into a build argument", SeverityHigh, in.line,
					"ARG "+name+" has a default value; build arguments are recorded in the image history",
					"Pass secrets with a BuildKit secret mount (RUN --mount=type=secret) instead of ARG or ENV."))
			}
		case "FROM":
			if stageAlias != "" {
				stageUser[stageAlias] = cur.user
			}
			image, alias := fromImage(in.args)
			stageAlias = strings.ToLower(alias)
			cur.from, cur.userLine, cur.base = in.line, 0, image
			cur.user, cur.inherited = stageUser[strings.ToLower(image)]
			if unpinnedImage(image, stageUser) {
				out = append(out, issue(ruleDockerUnpinnedBase, "Base image is not pinned to a version", SeverityLow, in.line,
					"FROM "+image+" floats with whatever the registry tags latest, so a rebuild can pull a different, unreviewed image",
					"Pin the base image to a version tag, or better a digest (image@sha256:…), and update it deliberately."))
			}
		case "USER":
			cur.user, cur.userLine = strings.TrimSpace(in.args), in.line
		case "ENV":
			for _, name := range envNames(in.args) {
				if secretName(name) {
					out = append(out, issue(ruleDockerSecretEnv, "Dockerfile bakes a credential into an environment variable", SeverityHigh, in.line,
						"ENV "+name+" sets a value in the image; anyone who can pull the image can read it",
						"Inject the secret at run time (orchestrator secret, mounted file) or use a BuildKit secret mount at build time."))
				}
			}
		case "ADD":
			if src := addRemoteSource(in.args); src != "" {
				out = append(out, issue(ruleDockerAddURL, "ADD downloads a remote file into the image", SeverityMedium, in.line,
					"ADD "+redactURL(src)+" fetches content at build time without verifying it",
					"Download with RUN curl/wget and verify a checksum or signature, or use ADD --checksum=sha256:…"))
			}
		case "RUN":
			if pipeToShell.MatchString(in.args) {
				out = append(out, issue(ruleDockerPipeToShell, "Build pipes a download straight into a shell", SeverityHigh, in.line,
					"RUN executes a script fetched over the network without verifying it",
					"Download the script to a file, verify its checksum or signature, then run it."))
			}
			if insecureTLS.MatchString(in.args) {
				out = append(out, issue(ruleDockerInsecureTLS, "Build disables TLS certificate verification", SeverityMedium, in.line,
					"RUN downloads with certificate verification turned off, so anyone on the path can substitute the content",
					"Remove -k/--insecure/--no-check-certificate and install the CA the server needs."))
			}
		}
		if m := firstCredential(in.args); m != "" {
			out = append(out, issue(ruleDockerSecretLiteral, "Dockerfile contains a hard-coded credential", SeverityCritical, in.line,
				"a "+m+" appears in the file and is stored in the image and the repository history",
				"Revoke the credential, remove it from the file and the history, and inject it at run time instead."))
		}
	}
	switch {
	case cur.from == 0 || !rootUser(cur.user):
	case cur.userLine > 0 || (cur.inherited && cur.user != ""):
		line := cur.userLine
		if line == 0 {
			line = cur.from
		}
		out = append(out, issue(ruleDockerRoot, "Container runs as root", SeverityMedium, line,
			"the final stage's USER is "+cur.user, "Switch to a non-root user (USER app or USER 10001) in the final stage."))
	default:
		out = append(out, issue(ruleDockerRoot, "Container may run as root", SeverityLow, cur.from,
			"the final stage sets no USER, so the container runs as "+cur.base+"'s user, which is root for most images",
			"Add a non-root user and switch to it (USER app or USER 10001) in the final stage."))
	}
	return out
}

// fromImage returns a FROM line's image and its stage alias.
func fromImage(args string) (image, alias string) {
	var fields []string
	for _, f := range strings.Fields(args) {
		if !strings.HasPrefix(f, "--") {
			fields = append(fields, f)
		}
	}
	if len(fields) == 0 {
		return "", ""
	}
	if len(fields) >= 3 && strings.EqualFold(fields[1], "as") {
		alias = fields[2]
	}
	return fields[0], alias
}

// unpinnedImage reports whether a base image floats: no tag, or the latest
// tag, and no digest. scratch, an earlier stage and an image named by a build
// argument the file does not set are not judged.
func unpinnedImage(image string, stages map[string]string) bool {
	_, stage := stages[strings.ToLower(image)]
	if image == "" || stage || strings.EqualFold(image, "scratch") || strings.Contains(image, "@") || strings.Contains(image, "$") {
		return false
	}
	slash := strings.LastIndex(image, "/")
	colon := strings.LastIndex(image, ":")
	if colon <= slash {
		return true
	}
	return image[colon+1:] == "latest"
}

// rootUser reports whether a USER value runs as root, or may: empty is no
// USER at all. A value from a variable is not judged.
func rootUser(user string) bool {
	if strings.Contains(user, "$") {
		return false
	}
	name, _, _ := strings.Cut(user, ":")
	return name == "" || name == "root" || name == "0"
}

// envNames returns the variable names an ENV instruction sets, in both the
// "ENV a=b c=d" and the legacy "ENV a b" forms.
func envNames(args string) []string {
	if !strings.Contains(strings.SplitN(args, " ", 2)[0], "=") {
		name, _, _ := strings.Cut(args, " ")
		return []string{name}
	}
	var out []string
	for _, f := range strings.Fields(args) {
		if name, v, ok := strings.Cut(f, "="); ok && strings.Trim(v, `"'`) != "" {
			out = append(out, name)
		}
	}
	return out
}

var secretNamePattern = regexp.MustCompile(`(?i)(password|passwd|secret|token|api_?key|private_?key|access_?key|credentials?)$`)

// secretName reports whether a variable name says it holds a credential.
// Names that only point at one (…_FILE, …_PATH) are not credentials.
func secretName(name string) bool {
	upper := strings.ToUpper(name)
	if strings.HasSuffix(upper, "_FILE") || strings.HasSuffix(upper, "_PATH") || strings.HasSuffix(upper, "_URL") {
		return false
	}
	return secretNamePattern.MatchString(name)
}

// addRemoteSource returns the first http(s) source of an ADD instruction
// unless the instruction verifies it with --checksum.
func addRemoteSource(args string) string {
	if strings.Contains(args, "--checksum=") {
		return ""
	}
	for _, f := range strings.Fields(args) {
		lf := strings.ToLower(f)
		if strings.HasPrefix(lf, "http://") || strings.HasPrefix(lf, "https://") {
			return f
		}
	}
	return ""
}

// redactURL drops a URL's userinfo, query and fragment, where tokens live,
// before it is quoted in a finding.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "a remote URL"
	}
	u.User, u.RawQuery, u.Fragment, u.RawFragment = nil, "", "", ""
	return u.String()
}

var (
	pipeToShell = regexp.MustCompile(`\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b`)
	insecureTLS = regexp.MustCompile(`\bcurl\b[^|;&]*\s(-k|--insecure)\b|\bwget\b[^|;&]*\s--no-check-certificate\b`)
)

// credentialPatterns are well-known credential formats, matched anywhere.
var credentialPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"AWS access key ID", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"GitHub token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`)},
	{"Slack token", regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}`)},
	{"Stripe live key", regexp.MustCompile(`\b[rs]k_live_[A-Za-z0-9]{16,}`)},
	{"private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
}

func firstCredential(s string) string {
	for _, p := range credentialPatterns {
		if p.re.MatchString(s) {
			return p.name
		}
	}
	return ""
}
