package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

func newDynamicClient(config *rest.Config) (*dynamic.DynamicClient, error) {
	cfg := dynamic.ConfigFor(config)
	cfg.ContentType, cfg.AcceptContentTypes = "application/json", "application/json"
	cfg.GroupVersion = nil
	cfg.NegotiatedSerializer = dynamicListSerializer{cfg.NegotiatedSerializer}
	client, err := rest.UnversionedRESTClientFor(cfg)
	if err != nil {
		return nil, fmt.Errorf("newDynamicClient: %w", err)
	}
	return dynamic.New(client), nil
}

// The unstructured decoder normalizes missing and null items to an empty
// slice. Validate presence before that normalization loses the distinction.
type dynamicListSerializer struct{ runtime.NegotiatedSerializer }

func (s dynamicListSerializer) DecoderToVersion(decoder runtime.Decoder, version runtime.GroupVersioner) runtime.Decoder {
	return dynamicListDecoder{s.NegotiatedSerializer.DecoderToVersion(decoder, version)}
}

type dynamicListDecoder struct{ runtime.Decoder }

func (d dynamicListDecoder) Decode(data []byte, defaults *schema.GroupVersionKind, into runtime.Object) (runtime.Object, *schema.GroupVersionKind, error) {
	var envelope struct {
		Kind  string            `json:"kind"`
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return nil, nil, fmt.Errorf("decode dynamic resource: %w", err)
	}
	if strings.HasSuffix(envelope.Kind, "List") && envelope.Items == nil {
		return nil, nil, fmt.Errorf("decode dynamic resource: list omitted items")
	}
	return d.Decoder.Decode(data, defaults, into)
}

func listDynamicResources(ctx context.Context, client dynamic.Interface, gvr schema.GroupVersionResource) ([]unstructured.Unstructured, error) {
	return listPages(ctx, func(opts metav1.ListOptions) ([]unstructured.Unstructured, string, string, error) {
		list, err := client.Resource(gvr).Namespace("").List(ctx, opts)
		if err != nil {
			return nil, "", "", fmt.Errorf("list %s: %w", gvr.Resource, err)
		}
		return list.Items, list.GetContinue(), list.GetResourceVersion(), nil
	})
}
