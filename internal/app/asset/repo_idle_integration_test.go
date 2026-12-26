//go:build integration

package asset

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// The idle shapes executed by ClickHouse: the joins, the account-region read
// scopes and the balancer verdicts are SQL the unit tests cannot run.
//
// Requires `docker compose up` and applied migrations (graph migrate).
func TestCHRepo_IdleShapes(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)
	svc := NewService(repo)

	p := "it-idle-" + time.Now().Format("150405.000000") + "-"
	now := time.Now().UTC().Truncate(time.Second)
	old := now.Add(-5 * 24 * time.Hour)
	acct, unread, region := p+"acct", p+"acct-unread", "us-east-1"
	days := func(n int) string { return now.Add(-time.Duration(n) * 24 * time.Hour).Format(time.RFC3339) }
	mk := func(id, typ, account string, seen time.Time, meta map[string]string) Asset {
		return Asset{ID: p + id, Name: id, Type: typ, Provider: ProviderAWS, Region: region, AccountID: account,
			Metadata: meta, DiscoveredAt: now.Add(-400 * 24 * time.Hour), LastSeen: seen}
	}
	tagged := func(a Asset, k string) Asset { a.Tags = map[string]string{k: "x"}; return a }
	fwd := func(tgs ...string) string {
		if len(tgs) == 0 {
			return `[{"port":80,"protocol":"HTTP","forward":"none"}]`
		}
		return `[{"port":443,"protocol":"HTTPS","forward":"open","target_groups":["` + p + strings.Join(tgs, `","`+p) + `"]}]`
	}
	snap := func(id, account string, seen time.Time, volume, backsAMI string) Asset {
		meta := map[string]string{"state": "completed", "volume_id": volume, "volume_gb": "100", "created_at": days(200)}
		if backsAMI != "" {
			meta["backs_ami"] = backsAMI
		}
		return mk(id, "ebs_snapshot", account, seen, meta)
	}
	lb := func(id string, seen time.Time, typ, listeners, forwarding, answers string) Asset {
		meta := map[string]string{"type": typ, "state": "active"}
		if forwarding != "" {
			meta["listener_count"], meta["listener_forwarding"] = listeners, forwarding
		}
		if answers != "" {
			meta["listener_answers_directly"] = answers
		}
		return mk(id, "load_balancer", acct, seen, meta)
	}
	gone, live := p+"vol-gone", p+"vol-live"
	assets := []Asset{
		// Volumes: one in use (it proves the account-region's volumes were
		// read), one stopped instance's root, one idle but stale.
		mk("vol-live", "ebs_volume", acct, now, map[string]string{"state": "in-use", "size_gb": "50", "volume_type": "gp3"}),
		mk("vol-root", "ebs_volume", acct, now, map[string]string{"state": "in-use", "size_gb": "8", "volume_type": "gp3"}),
		mk("vol-stale", "ebs_volume", acct, old, map[string]string{"state": "available", "size_gb": "10", "volume_type": "gp3"}),

		snap("snap-orphan", acct, now, gone, "false"),
		mk("snap-young", "ebs_snapshot", acct, now, map[string]string{"state": "completed", "volume_id": gone, "backs_ami": "false", "created_at": days(10)}),
		snap("snap-live", acct, now, live, "false"),
		snap("snap-ami", acct, now, gone, "true"),
		tagged(snap("snap-backup", acct, now, gone, "false"), "aws:backup:source-resource"),
		tagged(snap("snap-dlm", acct, now, gone, "false"), "aws:dlm:lifecycle-policy-id"),
		snap("snap-copy", acct, now, "vol-ffffffff", "false"),
		snap("snap-novol", acct, now, "", "false"),
		snap("snap-amiunread", acct, now, gone, ""),
		snap("snap-unread", unread, now, p+"vol-x", "false"),
		snap("snap-stale-orphan", acct, old, gone, "false"),
		snap("snap-stale-live", acct, old, live, "false"),

		mk("i-running", "ec2_instance", acct, now, map[string]string{"state": "running", "image_id": p + "ami-used"}),
		mk("i-stopped", "ec2_instance", acct, now, map[string]string{"state": "stopped", "stopped_at": days(60), "root_volume_id": p + "vol-root", "image_id": p + "ami-used"}),
		mk("i-recent", "ec2_instance", acct, now, map[string]string{"state": "stopped", "stopped_at": days(2), "root_volume_id": p + "vol-root"}),
		mk("i-nostop", "ec2_instance", acct, now, map[string]string{"state": "stopped"}),
		mk("i-badstop", "ec2_instance", acct, now, map[string]string{"state": "stopped", "stopped_at": "soon"}),
		mk("i-stale-recent", "ec2_instance", acct, old, map[string]string{"state": "stopped", "stopped_at": days(6)}),
		tagged(mk("i-asg", "ec2_instance", acct, now, map[string]string{"state": "stopped", "stopped_at": days(60)}), "aws:autoscaling:groupName"),

		mk("ami-used", "ami", acct, now, map[string]string{"state": "available"}),
		mk("ami-unused", "ami", acct, now, map[string]string{"state": "available"}),
		mk("ami-unread", "ami", unread, now, map[string]string{"state": "available"}),
		mk("ami-stale-used", "ami", acct, old, map[string]string{"state": "available"}),
		mk("ami-stale-unused", "ami", acct, old, map[string]string{"state": "available"}),

		lb("lb-empty", now, "application", "1", fwd("tg-empty"), "false"),
		lb("lb-used", now, "application", "1", fwd("tg-empty", "tg-used"), "false"),
		lb("lb-none", now, "network", "0", "[]", "false"),
		lb("lb-redirect", now, "application", "1", fwd(), "false"),
		lb("lb-fixed", now, "application", "2", fwd("tg-empty"), "true"),
		lb("lb-oldrow", now, "application", "1", fwd("tg-empty"), ""),
		lb("lb-unread", now, "application", "", "", ""),
		lb("lb-tg-unread", now, "application", "1", fwd("tg-unread"), "false"),
		lb("lb-stale-used", old, "application", "1", fwd("tg-used"), "false"),
		mk("lb-classic", "load_balancer", acct, now, map[string]string{"type": "classic", "listener_count": "0"}),
		mk("tg-empty", "lb_target_group", acct, now, map[string]string{"targets": ""}),
		mk("tg-used", "lb_target_group", acct, now, map[string]string{"targets": "i-1"}),
		mk("tg-unread", "lb_target_group", acct, now, map[string]string{}),

		mk("eip", "elastic_ip", acct, now, map[string]string{}),
		mk("rec", "dns_record", acct, now, map[string]string{"type": "A", "values": "203.0.113.10"}),
	}
	// ami-stale-used is run by an instance, so only ami-stale-unused is stale.
	assets = append(assets, mk("i-old-ami", "ec2_instance", acct, now, map[string]string{"state": "running", "image_id": p + "ami-stale-used"}))
	edges := []Edge{{SrcID: p + "rec", SrcType: "dns_record", DstID: p + "eip", DstType: "elastic_ip",
		EdgeType: "dns_points_to", Properties: map[string]string{"matched_value": "203.0.113.10"}}}

	// The counts are global, so this run's share is the change it makes
	// (integration tests run one package at a time).
	staleBefore, err := repo.IdleStale(ctx, IdleFreshness, SnapshotOrphanAge, StoppedInstanceAge)
	require.NoError(t, err)
	unassessedBefore, err := repo.IdleUnassessed(ctx, IdleFreshness, SnapshotOrphanAge)
	require.NoError(t, err)

	require.NoError(t, svc.Ingest(ctx, assets, edges))
	t.Cleanup(func() {
		_ = ch.Exec(context.Background(), "ALTER TABLE assets DELETE WHERE id LIKE ?", p+"%")
		_ = ch.Exec(context.Background(), "ALTER TABLE graph_edges DELETE WHERE src_id LIKE ?", p+"%")
	})

	ours := func(rs []IdleResource) map[string]IdleResource {
		out := map[string]IdleResource{}
		for _, r := range rs {
			if strings.HasPrefix(r.ID, p) {
				out[strings.TrimPrefix(r.ID, p)] = r
			}
		}
		return out
	}
	keys := func(m map[string]IdleResource) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		return out
	}

	snaps, err := repo.IdleSnapshots(ctx, IdleFreshness, SnapshotOrphanAge, 10000)
	require.NoError(t, err)
	got := ours(snaps)
	require.ElementsMatch(t, []string{"snap-orphan"}, keys(got),
		"young, live-volume, AMI-backing, backup, copied, AMI-unread and unread-scope snapshots are not listed")
	require.Equal(t, 100, got["snap-orphan"].SizeGB)
	require.Equal(t, gone, got["snap-orphan"].RefID)
	require.False(t, got["snap-orphan"].CreatedAt.IsZero())

	images, err := repo.IdleImages(ctx, IdleFreshness, 10000)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"ami-unused"}, keys(ours(images)), "a used AMI and one in an unread scope are not listed")

	lbs, err := repo.IdleLoadBalancers(ctx, IdleFreshness, 10000)
	require.NoError(t, err)
	gotLB := ours(lbs)
	require.ElementsMatch(t, []string{"lb-empty", "lb-none"}, keys(gotLB), "a fixed-response balancer serves; an old row is unknown")
	require.Equal(t, 1, gotLB["lb-empty"].TargetGroups)
	require.Equal(t, 0, gotLB["lb-none"].TargetGroups)
	require.Equal(t, "network", gotLB["lb-none"].LBType)

	stopped, err := repo.IdleStoppedInstances(ctx, IdleFreshness, StoppedInstanceAge, 10000)
	require.NoError(t, err)
	gotI := ours(stopped)
	require.ElementsMatch(t, []string{"i-stopped"}, keys(gotI),
		"recently stopped, Auto Scaling and unknown-stop-time instances are not listed")
	require.True(t, gotI["i-stopped"].RefFound)
	require.Equal(t, 8, gotI["i-stopped"].SizeGB)
	require.Equal(t, "gp3", gotI["i-stopped"].VolumeType)
	require.False(t, gotI["i-stopped"].StoppedAt.IsZero())

	stale, err := repo.IdleStale(ctx, IdleFreshness, SnapshotOrphanAge, StoppedInstanceAge)
	require.NoError(t, err)
	require.Equal(t, 3, stale-staleBefore,
		"vol-stale, snap-stale-orphan and ami-stale-unused: a stale resource idle by the listed rule, never one the rule calls used")

	unassessed, err := repo.IdleUnassessed(ctx, IdleFreshness, SnapshotOrphanAge)
	require.NoError(t, err)
	require.Equal(t, 10, unassessed-unassessedBefore,
		"snap-copy, snap-novol, snap-amiunread, snap-unread, ami-unread, lb-oldrow, lb-unread, lb-tg-unread, i-nostop and i-badstop")

	ptrs, err := repo.DNSPointersTo(ctx, []string{p + "eip", p + "lb-empty"}, 21)
	require.NoError(t, err)
	require.Len(t, ptrs, 1)
	require.Equal(t, p+"rec", ptrs[0].SrcID)
	require.Equal(t, "203.0.113.10", ptrs[0].Properties["matched_value"])
}
