// Package oci reads Object Storage bucket configuration for a single OCI compartment and region.
package oci

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/objectstorage"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

type Collector struct{}

func New() *Collector { return &Collector{} }

var regionName = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)+-[0-9]+$`)

func clientFor(cfg map[string]string) (objectstorage.ObjectStorageClient, error) {
	region := cfg["region"]
	if !regionName.MatchString(region) {
		return objectstorage.ObjectStorageClient{}, fmt.Errorf("oci: invalid region identifier")
	}
	p := common.NewRawConfigurationProvider(cfg["tenancy_id"], cfg["user_id"], region, cfg["fingerprint"], cfg["private_key_pem"], nil)
	c, err := objectstorage.NewObjectStorageClientWithConfigurationProvider(p)
	if err != nil {
		return c, fmt.Errorf("oci: cannot initialize API signing credentials")
	}
	h := safenet.New(30 * time.Second)
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.HTTPClient = h
	return c, nil
}

func (*Collector) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	c, err := clientFor(cfg)
	if err != nil {
		return collect.Result{}, err
	}
	return readBuckets(ctx, c, cfg)
}

func same(s *string, v string) bool { return s != nil && *s == v }

func readBuckets(ctx context.Context, c objectstorage.ObjectStorageClient, cfg map[string]string) (collect.Result, error) {
	ns, compartment := cfg["namespace"], cfg["compartment_id"]
	if ns == "" || compartment == "" {
		return collect.Result{}, fmt.Errorf("oci: missing namespace or compartment")
	}
	identity, err := c.GetNamespace(ctx, objectstorage.GetNamespaceRequest{})
	if err != nil {
		return collect.Result{}, fmt.Errorf("oci: get namespace: %w", err)
	}
	if !same(identity.Value, ns) {
		return collect.Result{}, fmt.Errorf("oci: namespace differs from signing tenancy")
	}
	req := objectstorage.ListBucketsRequest{NamespaceName: &ns, CompartmentId: &compartment, Limit: common.Int(100)}
	res := collect.Result{}
	pages := map[string]bool{}
	names := map[string]bool{}
	ids := map[string]bool{}
	now := time.Now()
	for {
		list, err := c.ListBuckets(ctx, req)
		if err != nil {
			return collect.Result{}, fmt.Errorf("oci: list buckets: %w", err)
		}
		if list.Items == nil {
			return collect.Result{}, fmt.Errorf("oci: missing bucket list")
		}
		for _, row := range list.Items {
			if !same(row.Namespace, ns) || !same(row.CompartmentId, compartment) || row.Name == nil || *row.Name == "" || names[*row.Name] {
				return collect.Result{}, fmt.Errorf("oci: inconsistent bucket list identity")
			}
			names[*row.Name] = true
			detail, err := c.GetBucket(ctx, objectstorage.GetBucketRequest{NamespaceName: &ns, BucketName: row.Name})
			if err != nil {
				return collect.Result{}, fmt.Errorf("oci: get bucket: %w", err)
			}
			b := detail.Bucket
			if !same(b.CompartmentId, compartment) || !same(b.Namespace, ns) || !same(b.Name, *row.Name) || b.Id == nil || *b.Id == "" || ids[*b.Id] {
				return collect.Result{}, fmt.Errorf("oci: bucket identity changed during enumeration")
			}
			ids[*b.Id] = true
			meta := map[string]string{"compartment_id": compartment, "namespace": ns}
			switch b.PublicAccessType {
			case objectstorage.BucketPublicAccessTypeNopublicaccess, objectstorage.BucketPublicAccessTypeObjectread, objectstorage.BucketPublicAccessTypeObjectreadwithoutlist:
				meta["public_access_type"] = string(b.PublicAccessType)
			default:
				return collect.Result{}, fmt.Errorf("oci: missing or unknown bucket public access type")
			}
			res.Assets = append(res.Assets, asset.Asset{ID: *b.Id, Name: *b.Name, Type: "oci_bucket", Provider: asset.ProviderOCI, AccountID: cfg["tenancy_id"], Region: cfg["region"], Metadata: meta, LastSeen: now, DiscoveredAt: now})
		}
		if list.OpcNextPage == nil {
			return res, nil
		}
		token := *list.OpcNextPage
		if token == "" || pages[token] {
			return collect.Result{}, fmt.Errorf("oci: invalid or repeated pagination token")
		}
		pages[token] = true
		req.Page = list.OpcNextPage
	}
}
