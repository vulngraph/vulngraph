package upstream

import (
	"fmt"
	"io/fs"
	"regexp"
	"strings"
)

// A catalogue page can list several benchmarks, including variants with
// independent version numbers. Match the complete published product name.
type cisListing struct {
	page, title string
}

var cisListings = map[string]cisListing{
	"cis-aws-foundations":   {"amazon_web_services", "Amazon Web Services Foundations"},
	"cis-azure-foundations": {"azure", "Microsoft Azure Foundations"},
	"cis-gcp-foundation":    {"google_cloud_computing_platform", "Google Cloud Platform Foundation"},
	"cis-kubernetes":        {"kubernetes", "Kubernetes"},
	"cis-oci-foundations":   {"oracle_cloud", "Oracle Cloud Infrastructure Foundations"},
	"cis-aks":               {"kubernetes", "Azure Kubernetes Service (AKS)"},
	"cis-eks":               {"kubernetes", "Amazon Elastic Kubernetes Service (EKS)"},
	"cis-gke":               {"kubernetes", "Google Kubernetes Engine (GKE)"},
}

func (l cisListing) path() string { return "cis/" + l.page + ".html" }

// CISCatalogueURL resolves only the publisher pages used by the shipped matrices.
func CISCatalogueURL(path string) (string, bool) {
	for _, l := range cisListings {
		if l.path() == path {
			return "https://www.cisecurity.org/benchmark/" + l.page, true
		}
	}
	return "", false
}

var cisRow = regexp.MustCompile(`<div\s+class="benchmark"[^>]*>\s*([^<>]+?)\s+\(([0-9]+\.[0-9]+\.[0-9]+)\)\s*</div>`)

func (l cisListing) edition(bundle fs.FS) (string, error) {
	raw, err := fs.ReadFile(bundle, l.path())
	if err != nil {
		return "", fmt.Errorf("CIS catalogue: %w", err)
	}
	var editions []string
	for _, row := range cisRow.FindAllStringSubmatch(string(raw), -1) {
		if strings.Join(strings.Fields(row[1]), " ") == l.title {
			editions = append(editions, row[2])
		}
	}
	if len(editions) == 0 {
		return "", fmt.Errorf("%s: no published edition for %q", l.path(), l.title)
	}
	return newest(editions), nil
}
