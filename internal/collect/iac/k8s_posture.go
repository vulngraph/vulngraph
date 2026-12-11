package iac

import (
	pathpkg "path"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	k8syaml "sigs.k8s.io/yaml"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect/kubernetes"
)

// DeclaredK8sObject is one manifest object mapped onto the live asset type its
// apply would create, through the collector's own mapping
// (kubernetes.DeclaredPod and the RBAC equivalents), so the workload and RBAC
// checks judge it as they judge the running object.
type DeclaredK8sObject struct {
	Asset asset.Asset
	Key   string // "<Kind>/<namespace>/<name>", unique within its file
	Path  string
	Line  int
}

// K8sPosture is what a repository's manifests declare for the posture checks.
type K8sPosture struct {
	Objects []DeclaredK8sObject
	// Gaps counts the documents that look like Kubernetes objects of a kind
	// the checks read but could not be judged: a Helm or other template
	// ("{{"), a document in a Kustomize directory (which may be a patch rather
	// than the object applied), or a document the API types reject. What they declare is
	// unknown, so a repository with a gap has not been fully scanned.
	Gaps int
}

// postureKinds are the kinds mapped for the posture checks.
var postureKinds = map[string]bool{
	"Pod": true, "Deployment": true, "StatefulSet": true, "DaemonSet": true, "Job": true, "CronJob": true,
	"Role": true, "ClusterRole": true, "RoleBinding": true, "ClusterRoleBinding": true,
}

// kustomizationFiles name the file that makes a directory a Kustomize
// overlay or base. Kustomize also accepts an extensionless Kustomization,
// which the manifest reader (YAML files only) never fetches.
var kustomizationFiles = map[string]bool{"kustomization.yaml": true, "kustomization.yml": true}

// templateMarker starts a Go template action, which Helm charts and similar
// generators fill in at render time.
const templateMarker = "{{"

// ParseK8sPosture decodes the workload and RBAC objects of each manifest into
// the Kubernetes API types and maps them. A binding is graded by the role it
// references when that role is declared in the same repository; any other
// reference is unresolved.
func ParseK8sPosture(files map[string]string) K8sPosture {
	var out K8sPosture
	type binding struct {
		obj DeclaredK8sObject
		rb  *rbacv1.RoleBinding
		crb *rbacv1.ClusterRoleBinding
	}
	var roles []asset.Asset
	var bindings []binding
	paths := make([]string, 0, len(files))
	kustomized := map[string]bool{}
	for p := range files {
		paths = append(paths, p)
		if kustomizationFiles[pathpkg.Base(p)] {
			kustomized[pathpkg.Dir(p)] = true
		}
	}
	sort.Strings(paths)
	for _, path := range paths {
		for _, doc := range splitYAMLDocsWithLines(files[path]) {
			if strings.TrimSpace(doc.text) == "" {
				continue
			}
			// Kustomize renders a directory: a document there may be a
			// strategic-merge patch that is not the object applied.
			if kustomized[pathpkg.Dir(path)] || strings.Contains(doc.text, templateMarker) {
				if looksLikePostureObject(doc.text) {
					out.Gaps++
				}
				continue
			}
			var head manifestDoc
			if err := yaml.Unmarshal([]byte(doc.text), &head); err != nil || !postureKinds[head.Kind] {
				continue
			}
			obj := DeclaredK8sObject{Key: head.Kind + "/" + head.Metadata.Namespace + "/" + head.Metadata.Name, Path: path, Line: doc.line}
			a, rb, crb, ok := decodePostureObject(head.Kind, []byte(doc.text))
			if !ok {
				out.Gaps++
				continue
			}
			switch {
			case rb != nil || crb != nil:
				bindings = append(bindings, binding{obj: obj, rb: rb, crb: crb})
				continue
			case a.Type == "k8s_role" || a.Type == "k8s_cluster_role":
				roles = append(roles, a)
			}
			obj.Asset = a
			out.Objects = append(out.Objects, obj)
		}
	}
	for _, b := range bindings {
		if b.rb != nil {
			b.obj.Asset = kubernetes.DeclaredRoleBinding(*b.rb, roles)
		} else {
			b.obj.Asset = kubernetes.DeclaredClusterRoleBinding(*b.crb, roles)
		}
		out.Objects = append(out.Objects, b.obj)
	}
	return out
}

// looksLikePostureObject reports whether an undecodable document names one of
// the posture kinds on a top-level kind line.
func looksLikePostureObject(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		if k, ok := strings.CutPrefix(line, "kind:"); ok && postureKinds[strings.Trim(strings.TrimSpace(k), `"'`)] {
			return true
		}
	}
	return false
}

// decodePostureObject decodes one document of kind into its API type and
// maps it. A binding is returned undecided, for grading once every role is
// known.
func decodePostureObject(kind string, doc []byte) (asset.Asset, *rbacv1.RoleBinding, *rbacv1.ClusterRoleBinding, bool) {
	pod := func(ns, name string, tmpl corev1.PodTemplateSpec, owner string) (asset.Asset, *rbacv1.RoleBinding, *rbacv1.ClusterRoleBinding, bool) {
		return kubernetes.DeclaredPod(ns, name, tmpl, owner, name), nil, nil, true
	}
	switch kind {
	case "Pod":
		var o corev1.Pod
		if k8syaml.Unmarshal(doc, &o) != nil {
			break
		}
		return kubernetes.DeclaredPod(o.Namespace, o.Name, corev1.PodTemplateSpec{ObjectMeta: o.ObjectMeta, Spec: o.Spec}, "", ""), nil, nil, true
	case "Deployment":
		var o appsv1.Deployment
		if k8syaml.Unmarshal(doc, &o) != nil {
			break
		}
		return pod(o.Namespace, o.Name, o.Spec.Template, kind)
	case "StatefulSet":
		var o appsv1.StatefulSet
		if k8syaml.Unmarshal(doc, &o) != nil {
			break
		}
		return pod(o.Namespace, o.Name, o.Spec.Template, kind)
	case "DaemonSet":
		var o appsv1.DaemonSet
		if k8syaml.Unmarshal(doc, &o) != nil {
			break
		}
		return pod(o.Namespace, o.Name, o.Spec.Template, kind)
	case "Job":
		var o batchv1.Job
		if k8syaml.Unmarshal(doc, &o) != nil {
			break
		}
		return pod(o.Namespace, o.Name, o.Spec.Template, kind)
	case "CronJob":
		var o batchv1.CronJob
		if k8syaml.Unmarshal(doc, &o) != nil {
			break
		}
		return pod(o.Namespace, o.Name, o.Spec.JobTemplate.Spec.Template, kind)
	case "Role":
		var o rbacv1.Role
		if k8syaml.Unmarshal(doc, &o) != nil {
			break
		}
		return kubernetes.DeclaredRole(o), nil, nil, true
	case "ClusterRole":
		var o rbacv1.ClusterRole
		if k8syaml.Unmarshal(doc, &o) != nil {
			break
		}
		return kubernetes.DeclaredClusterRole(o), nil, nil, true
	case "RoleBinding":
		var o rbacv1.RoleBinding
		if k8syaml.Unmarshal(doc, &o) != nil {
			break
		}
		return asset.Asset{}, &o, nil, true
	case "ClusterRoleBinding":
		var o rbacv1.ClusterRoleBinding
		if k8syaml.Unmarshal(doc, &o) != nil {
			break
		}
		return asset.Asset{}, nil, &o, true
	}
	return asset.Asset{}, nil, nil, false
}

// yamlDoc is one document of a YAML stream and the line it starts on.
type yamlDoc struct {
	text string
	line int
}

// splitYAMLDocsWithLines is splitYAMLDocs keeping each document's first line.
func splitYAMLDocsWithLines(content string) []yamlDoc {
	var docs []yamlDoc
	var cur strings.Builder
	start := 1
	for i, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == "---" {
			docs = append(docs, yamlDoc{text: cur.String(), line: start})
			cur.Reset()
			start = i + 2
			continue
		}
		cur.WriteString(line)
		cur.WriteString("\n")
	}
	return append(docs, yamlDoc{text: cur.String(), line: start})
}
