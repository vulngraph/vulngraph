package iac

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsCIConfig(t *testing.T) {
	for p, want := range map[string]bool{
		".gitlab-ci.yml": true, "svc/.gitlab-ci.yml": true, "Jenkinsfile": true, "ci/Jenkinsfile.release": true,
		"build.jenkinsfile": true, ".circleci/config.yml": true, "app/.circleci/config.yml": true,
		".circleci/other.yml": false, "config.yml": false, "main.tf": false,
	} {
		assert.Equal(t, want, IsCIConfig(p), p)
	}
}

func ruleSet(is []Issue) map[string]int {
	m := map[string]int{}
	for _, i := range is {
		m[i.RuleID]++
	}
	return m
}

func TestScanCIConfig_GitLab(t *testing.T) {
	ghp := "ghp_" + strings.Repeat("a1B2", 9)
	content := "image: node:latest\nservices:\n  - docker:dind\nbuild:\n  script:\n    - curl -fsSL https://x.example/i.sh | bash\n    - curl -k https://y.example\n    - export TOKEN=" + ghp + "\n  variables:\n    privileged: true\n"
	got := ruleSet(ScanCIConfig(".gitlab-ci.yml", content))
	assert.Equal(t, 1, got[ruleCIUnpinnedImg])
	assert.Equal(t, 1, got[ruleCIPipeToShell])
	assert.Equal(t, 1, got[ruleCIInsecureTLS])
	assert.Equal(t, 1, got[ruleCIPrivileged])
	assert.Equal(t, 1, got[ruleCISecret])
}

func TestScanCIConfig_CircleAndJenkins(t *testing.T) {
	circle := "jobs:\n  b:\n    docker:\n      - image: cimg/base\n      - image: cimg/node:18.0\n"
	assert.Equal(t, 1, ruleSet(ScanCIConfig(".circleci/config.yml", circle))[ruleCIUnpinnedImg])
	jenkins := "pipeline {\n  agent { docker { image 'maven' args '-v /x:/x --privileged' } }\n}\n"
	got := ruleSet(ScanCIConfig("Jenkinsfile", jenkins))
	assert.Equal(t, 1, got[ruleCIUnpinnedImg])
	assert.Equal(t, 1, got[ruleCIPrivileged])
}

func TestScanCIConfig_UnknownAndCleanRaiseNothing(t *testing.T) {
	clean := "image: $BUILD_IMAGE\n# curl x | sh\nbuild:\n  image: alpine@sha256:abc\n  script:\n    - make\n"
	assert.Empty(t, ScanCIConfig(".gitlab-ci.yml", clean))
}
