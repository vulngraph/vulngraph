package main

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tableFixture() []scanFinding {
	return []scanFinding{
		{
			Severity: "critical", CheckID: "aws-s3-public-bucket", Region: "eu-west-1",
			ResourceID: "arn:aws:s3:::acme-customer-exports-production-eu-west-1-0123456789",
			Title:      "S3 bucket allows public read access through its bucket policy",
		},
		{
			Severity: "high", CheckID: "aws-iam-user-no-mfa", Region: "global",
			ResourceID: "arn:aws:iam::123456789012:user/build-automation-service-account",
			Title:      "IAM user with console access has no MFA device",
		},
	}
}

func longestLine(s string) int {
	n := 0
	for _, l := range strings.Split(s, "\n") {
		n = max(n, utf8.RuneCountInString(l))
	}
	return n
}

func TestWriteTable_FitsWidth(t *testing.T) {
	for _, width := range []int{80, 100, 160} {
		var out bytes.Buffer
		require.NoError(t, writeTable(&out, tableFixture(), width))
		text := out.String()
		assert.LessOrEqual(t, longestLine(text), width, "width %d:\n%s", width, text)
		for _, keep := range []string{"SEVERITY", "CHECK", "critical", "aws-s3-public-bucket", "aws-iam-user-no-mfa"} {
			assert.Contains(t, text, keep, "width %d", width)
		}
	}
}

func TestWriteTable_NarrowDropsRegionAndTruncates(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, writeTable(&out, tableFixture(), 80))
	text := out.String()
	assert.NotContains(t, text, "REGION")
	assert.Contains(t, text, "…")
}

func TestWriteTable_WideEnoughKeepsEverything(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, writeTable(&out, tableFixture(), 400))
	text := out.String()
	assert.Contains(t, text, "REGION")
	assert.Contains(t, text, "eu-west-1")
	assert.NotContains(t, text, "…")
}

func TestWriteTable_NoWidthIsFull(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, writeTable(&out, tableFixture(), 0))
	text := out.String()
	for _, f := range tableFixture() {
		assert.Contains(t, text, f.ResourceID)
		assert.Contains(t, text, f.Title)
		assert.Contains(t, text, f.Region)
	}
	assert.Greater(t, longestLine(text), 150)
}

func TestTerminalWidth_NonTerminalIsUnlimited(t *testing.T) {
	getenv := func(string) string { return "60" }
	assert.Equal(t, 0, terminalWidth(&bytes.Buffer{}, getenv), "a buffer is not a terminal, COLUMNS is ignored")
}

func TestParseScanArgs_Wide(t *testing.T) {
	o, err := parseScanArgs([]string{"demo", "--wide"})
	require.NoError(t, err)
	assert.True(t, o.wide)
}
