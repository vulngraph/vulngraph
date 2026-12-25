package aws

import (
	"context"
	"fmt"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// ecsServiceGroupPrefix is how ECS stamps a task launched by a service:
// Task.Group = "service:<service name>". Standalone tasks carry "family:…".
const ecsServiceGroupPrefix = "service:"

// clusterTasks is what one cluster's RUNNING tasks say about the images in it.
// The two counters are the images no edge can carry, so their absence from the
// graph is recorded rather than read as "runs nothing".
type clusterTasks struct {
	images     map[string][]collect.RunningImage // service name → resolved digests
	unresolved map[string]int                    // service name → containers with no digest yet
	standalone int                               // tasks no service launched ("family:…")
}

// runningServiceImages returns, per service name, the image digests the
// cluster's RUNNING service tasks actually resolved — DescribeTasks'
// containers[].imageDigest, not the task definition's image string, because a
// tag ("app:latest") is mutable and only the digest identifies what runs.
//
// One cluster-wide ListTasks + DescribeTasks per 100 tasks rather than a call
// pair per service: the task's Group names its service, so the fan-out is
// bounded by task count, not service count. An error returns nothing for the
// cluster; the caller flags the sweep partial rather than reading "no image" as
// "runs nothing".
func runningServiceImages(ctx context.Context, client ecsAPI, clusterARN string) (*clusterTasks, error) {
	var taskARNs []string
	var token *string
	for {
		out, err := client.ListTasks(ctx, &ecs.ListTasksInput{
			Cluster:       &clusterARN,
			DesiredStatus: ecstypes.DesiredStatusRunning,
			NextToken:     token,
		})
		if err != nil {
			return nil, fmt.Errorf("runningServiceImages: list tasks: %w", err)
		}
		taskARNs = append(taskARNs, out.TaskArns...)
		if lastPage(out.NextToken) {
			break
		}
		if err := checkTokenAdvanced(token, out.NextToken); err != nil {
			return nil, fmt.Errorf("runningServiceImages: %w", err)
		}
		token = out.NextToken
	}

	ct := &clusterTasks{images: map[string][]collect.RunningImage{}, unresolved: map[string]int{}}
	seen := map[string]map[string]bool{} // service → digest set
	// DescribeTasks takes at most 100 tasks per call.
	for _, batch := range chunk(taskARNs, 100) {
		out, err := client.DescribeTasks(ctx, &ecs.DescribeTasksInput{Cluster: &clusterARN, Tasks: batch})
		if err != nil {
			return nil, fmt.Errorf("runningServiceImages: describe tasks: %w", err)
		}
		if len(out.Failures) > 0 {
			return nil, fmt.Errorf("runningServiceImages: %d tasks could not be described", len(out.Failures))
		}
		for _, task := range out.Tasks {
			group := awssdk.ToString(task.Group)
			if !strings.HasPrefix(group, ecsServiceGroupPrefix) {
				// A standalone task (RunTask / scheduled task) belongs to no
				// collected asset, so its images cannot hang off anything.
				ct.standalone++
				continue
			}
			svc := strings.TrimPrefix(group, ecsServiceGroupPrefix)
			for _, c := range task.Containers {
				img, ok := collect.ParseImageDigest(awssdk.ToString(c.ImageDigest), awssdk.ToString(c.Image))
				if !ok || img.Ref == "" {
					// Digest not resolved yet (PENDING) — nothing stable to key on.
					ct.unresolved[svc]++
					continue
				}
				if seen[svc] == nil {
					seen[svc] = map[string]bool{}
				}
				if seen[svc][img.Digest] {
					continue
				}
				seen[svc][img.Digest] = true
				ct.images[svc] = append(ct.images[svc], img)
			}
		}
	}
	return ct, nil
}

// serviceTargetGroups lists the target group ARNs a service registers its
// tasks with (classic ELB entries carry no target group and are skipped — the
// classic ELB is not collected as an asset).
func serviceTargetGroups(s ecstypes.Service) []string {
	var arns []string
	for _, lb := range s.LoadBalancers {
		if arn := awssdk.ToString(lb.TargetGroupArn); arn != "" {
			arns = append(arns, arn)
		}
	}
	return arns
}
