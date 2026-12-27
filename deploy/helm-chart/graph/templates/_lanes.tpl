{{/*
graph.pools: the enabled pools (values.yaml pools) as JSON, name -> pool, each
checked. A pool names the lanes of internal/jobs/lanes.go the chart can place
in its own Deployment: the presets sync (which also takes advisories), enrich,
respond and reenrich_bulk, and control. advisories is not offered alone: the
sync preset always takes it, so a pool of it would add a consumer, not move one. The graph lane
(engine) stays with the engine Deployment or the worker, where the graph is.
TestChartPoolLanesCoverEveryQueue parses the rendered GRAPH_LANES with the
binary's own parser.
*/}}
{{- define "graph.pools" -}}
{{- $allowed := list "control" "sync" "enrich" "respond" "reenrich_bulk" -}}
{{- $out := dict -}}
{{- $taken := dict -}}
{{- range $name, $pool := .Values.pools -}}
{{- if and $pool $pool.enabled -}}
{{- if and (not (kindIs "invalid" $pool.replicas)) (lt (int $pool.replicas) 1) -}}
{{- fail (printf "pools.%s.replicas is %v: a pool with no pods consumes nothing, so its lanes would queue forever; set pools.%s.enabled=false to give them back to the worker" $name $pool.replicas $name) -}}
{{- end -}}
{{- $spot := $pool.spot | default "allow" -}}
{{- if ne (len $pool.lanes) (len (uniq $pool.lanes)) -}}
{{- fail (printf "pools.%s.lanes names a lane twice: %s" $name (join ", " $pool.lanes)) -}}
{{- end -}}
{{- range $pool.lanes -}}
{{- $key := printf "%s/%s" (toString .) $spot -}}
{{- if and (ne (toString .) "control") (hasKey $taken $key) -}}
{{- fail (printf "pools.%s and pools.%s both take %s with spot: %s: a preset runs in one pool per spot setting (an on-demand and a spot pool of one preset is the one split the chart allows)" (get $taken $key) $name (toString .) $spot) -}}
{{- end -}}
{{- $_ := set $taken $key $name -}}
{{- end -}}
{{- if not (regexMatch "^[a-z][a-z0-9-]{0,30}$" $name) -}}
{{- fail (printf "pools.%s: a pool name is 1 to 31 lowercase letters, digits or hyphens, starting with a letter (the Deployment is graph-worker-<name>)" $name) -}}
{{- end -}}
{{- if empty $pool.lanes -}}
{{- fail (printf "pools.%s.lanes is empty: name the lanes this pool consumes (%s)" $name (join ", " $allowed)) -}}
{{- end -}}
{{- range $pool.lanes -}}
{{- if eq (toString .) "engine" -}}
{{- fail (printf "pools.%s names the engine lane: the graph lane runs where the graph is, in the engine Deployment (engine.enabled) or the worker" $name) -}}
{{- else if not (has (toString .) $allowed) -}}
{{- fail (printf "pools.%s names the lane %q: a pool takes %s (every other queue runs with control)" $name (toString .) (join ", " $allowed)) -}}
{{- end -}}
{{- end -}}
{{- range $pool.env -}}
{{- if eq .name "GRAPH_LANES" -}}
{{- fail (printf "pools.%s.env sets GRAPH_LANES: set pools.%s.lanes instead" $name $name) -}}
{{- end -}}
{{- end -}}
{{- if not (has ($pool.spot | default "allow") (list "avoid" "prefer" "allow")) -}}
{{- fail (printf "pools.%s.spot must be avoid, prefer or allow, got %q" $name (toString $pool.spot)) -}}
{{- end -}}
{{- $_ := set $out $name (merge (dict "replicas" (ternary 1 $pool.replicas (kindIs "invalid" $pool.replicas))) $pool) -}}
{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{/* graph.laneQueues expands lane names to the units the chart checks coverage on: sync also consumes advisories. */}}
{{- define "graph.laneQueues" -}}
{{- $out := list -}}
{{- range . -}}
{{- $out = append $out (toString .) -}}
{{- if eq (toString .) "sync" }}{{ $out = append $out "advisories" }}{{ end -}}
{{- end -}}
{{- toJson (uniq $out) -}}
{{- end -}}

{{/*
graph.workerLanes: the worker's GRAPH_LANES, empty for every lane (the default,
with no pool and no engine Deployment). Otherwise control, unless a pool takes
it; engine, unless the engine Deployment holds the graph; and each preset no
pool names. With engine.enabled and no pools that is
control,sync,enrich,respond,reenrich_bulk.
*/}}
{{- define "graph.workerLanes" -}}
{{- $pools := include "graph.pools" . | fromJson -}}
{{- $engine := and .Values.graphEngine.enabled .Values.engine.enabled -}}
{{- if or $pools $engine -}}
{{- $named := list -}}
{{- range $pools }}{{ $named = concat $named .lanes }}{{ end -}}
{{- $out := list -}}
{{- if not (has "control" $named) }}{{ $out = append $out "control" }}{{ end -}}
{{- if not $engine }}{{ $out = append $out "engine" }}{{ end -}}
{{- range list "sync" "enrich" "respond" "reenrich_bulk" -}}
{{- if not (has . $named) }}{{ $out = append $out . }}{{ end -}}
{{- end -}}
{{- if and .Values.worker.enabled (empty $out) -}}
{{- fail "the pools cover every lane, so the worker would have none: set worker.enabled=false" -}}
{{- end -}}
{{- join "," $out -}}
{{- end -}}
{{- end -}}

{{/*
graph.poolAffinity: a pool's scheduling. Its affinity value when set, else the
rule its spot setting names, on avoidSpotNodeLabelKey and the spot values.
*/}}
{{- define "graph.poolAffinity" -}}
{{- $pool := .pool -}}
{{- $spot := $pool.spot | default "allow" -}}
{{- if $pool.affinity }}
affinity:
  {{- toYaml $pool.affinity | nindent 2 }}
{{- else if ne $spot "allow" }}
{{- $term := dict "matchExpressions" (list (dict "key" .root.Values.avoidSpotNodeLabelKey "operator" (ternary "NotIn" "In" (eq $spot "avoid")) "values" (include "graph.spotValues" .root | fromJsonArray))) }}
affinity:
  nodeAffinity:
    {{- if eq $spot "avoid" }}
    requiredDuringSchedulingIgnoredDuringExecution:
      nodeSelectorTerms:
        {{- toYaml (list $term) | nindent 8 }}
    {{- else }}
    preferredDuringSchedulingIgnoredDuringExecution:
      - weight: 100
        preference:
          {{- toYaml $term | nindent 10 }}
    {{- end }}
{{- end }}
{{- with $pool.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with $pool.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/*
graph.alertSelectors: the component selectors the tokens in alerts/rules.yaml
stand for in the rendered layout, as JSON. holder: the pods holding the graph.
control: the one Deployment holding control. workers: every graph worker
Deployment. With no pool and no engine Deployment each is component="worker".
*/}}
{{- define "graph.alertSelectors" -}}
{{- $pools := include "graph.pools" . | fromJson -}}
{{- $engine := and .Values.graphEngine.enabled .Values.engine.enabled -}}
{{- $control := "worker" -}}
{{- $workers := list -}}
{{- if .Values.worker.enabled }}{{ $workers = append $workers "worker" }}{{ end -}}
{{- if $engine }}{{ $workers = append $workers "engine" }}{{ end -}}
{{- range $name, $pool := $pools -}}
{{- $workers = append $workers (printf "worker-%s" $name) -}}
{{- if has "control" $pool.lanes }}{{ $control = printf "worker-%s" $name }}{{ end -}}
{{- end -}}
{{- $match := printf "component=%q" (first ($workers | default (list "worker"))) -}}
{{- if gt (len $workers) 1 }}{{ $match = printf "component=~%q" (join "|" $workers) }}{{ end -}}
{{- $deployments := list "graph-worker" -}}
{{- range $workers }}{{ if ne . "worker" }}{{ $deployments = append $deployments (printf "graph-%s" .) }}{{ end }}{{ end -}}
{{- $deployments = append $deployments "graph-scanner" -}}
{{- toJson (dict
  "holder" (printf "component=%q" (ternary "engine" "worker" $engine))
  "control" (printf "component=%q" $control)
  "workers" $match
  "workerDeployments" (printf "deployment=~%q" (join "|" $deployments))) -}}
{{- end -}}
