package iac

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func dockerRules(t *testing.T, content string) map[string]Issue {
	t.Helper()
	return ruleIDs(ScanDockerfile("Dockerfile", content))
}

func TestScanDockerfile_Violations(t *testing.T) {
	got := dockerRules(t, `# syntax=docker/dockerfile:1
FROM ubuntu
ARG DB_PASSWORD=hunter2
ENV API_TOKEN=abc123 LOG_LEVEL=info
ADD https://example.com/tool.tar.gz /opt/
RUN apt-get update && \
    curl -fsSL https://get.example.com/install.sh | sh
RUN wget --no-check-certificate https://example.com/x -O /x
RUN echo `+"AKIA"+`ABCDEFGHIJKLMNOP > /root/.aws/key
USER root
`)
	for _, rule := range []string{ruleDockerUnpinnedBase, ruleDockerSecretEnv, ruleDockerAddURL, ruleDockerPipeToShell,
		ruleDockerInsecureTLS, ruleDockerSecretLiteral, ruleDockerRoot} {
		require.Contains(t, got, rule)
	}
	require.Equal(t, 6, got[ruleDockerPipeToShell].Line, "a continued instruction reports its first line")
	require.Equal(t, 10, got[ruleDockerRoot].Line)
	require.Equal(t, SeverityMedium, got[ruleDockerRoot].Severity)
}

func TestScanDockerfile_Compliant(t *testing.T) {
	got := dockerRules(t, `FROM golang:1.25 AS build
RUN go build -o /app .
FROM gcr.io/distroless/static@sha256:0123456789abcdef
ARG VERSION=1.0
ENV CONFIG_FILE=/etc/app.yaml TOKEN_PATH=/run/token
ADD --checksum=sha256:abc https://example.com/x /x
COPY --from=build /app /app
RUN curl -fsSLo /tmp/install.sh https://example.com/install.sh && sha256sum -c sums && sh /tmp/install.sh
USER 10001:10001
`)
	require.Empty(t, got)
}

// What the file does not decide is not judged: a base image from a build
// argument, and a stage built FROM an earlier stage that switched user.
func TestScanDockerfile_UnknownIsNotJudged(t *testing.T) {
	got := dockerRules(t, `ARG BASE
FROM ${BASE} AS base
USER app
FROM base
RUN make
`)
	require.Empty(t, got)

	noUser := dockerRules(t, "FROM alpine:3.20\nRUN make\n")
	require.Equal(t, SeverityLow, noUser[ruleDockerRoot].Severity, "no USER defers to the base image, which is usually root")
}

func TestScanDockerfile_HeredocBodyIsNotAnInstruction(t *testing.T) {
	got := dockerRules(t, "FROM alpine:3.20\nRUN <<EOF\nUSER root\nENV PASSWORD=x\nEOF\nUSER app\n")
	require.Empty(t, got)
}

// A scan's Dockerfile rules are rules it still produces, so their findings
// close as fixed rather than as retired.
func TestDockerfileRulesAreProduced(t *testing.T) {
	for _, rule := range []string{ruleDockerRoot, ruleDockerAddURL, ruleDockerUnpinnedBase, ruleDockerPipeToShell,
		ruleDockerSecretEnv, ruleDockerSecretLiteral, ruleDockerInsecureTLS} {
		require.True(t, Produces(rule), rule)
	}
	require.False(t, Produces("iac-tf-sg-open-ingress"), "a retired rule")
	require.True(t, Produces("aws-s3-no-versioning"), "a live check")
}

// A credential in an ADD URL is never quoted into the finding.
func TestScanDockerfile_ADDURLIsRedacted(t *testing.T) {
	got := dockerRules(t, "FROM alpine:3.20\nADD https://bob:hunter2@example.com/x.tgz?token=abc123#frag /x\nUSER app\n")
	d := got[ruleDockerAddURL].Detail
	require.Contains(t, d, "https://example.com/x.tgz")
	require.NotContains(t, d, "hunter2")
	require.NotContains(t, d, "abc123")
}
