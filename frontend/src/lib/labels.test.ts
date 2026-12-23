import { describe, expect, test } from "vitest";
import { assetTypeLabel, factorLabel, humanize, sourceLabel } from "./labels";

describe("labels", () => {
  test.each([
    ["iam_policy", "IAM policy"],
    ["secretsmanager_secret", "Secrets Manager secret"],
    ["ecs_service", "ECS service"],
    ["ec2_instance", "EC2 instance"],
    ["github_repo", "GitHub repository"],
    ["github_workflow", "GitHub workflow"],
    ["k8s_service_account", "Kubernetes service account"],
    ["container_image", "Container image"],
    ["something_new", "Something new"],
  ])("asset type %s reads %s", (type, want) => {
    expect(assetTypeLabel(type)).toBe(want);
  });

  test.each([
    ["supply_chain", "Supply chain"],
    ["aws", "AWS"],
    ["github", "GitHub"],
    ["aws_guardduty", "GuardDuty"],
    ["cspm", "CSPM"],
    ["kubernetes", "Kubernetes"],
  ])("source %s reads %s", (source, want) => {
    expect(sourceLabel(source)).toBe(want);
  });

  test.each([
    ["epss", "EPSS"],
    ["kev", "KEV"],
    ["cross_cluster", "Cross-cluster"],
    ["base_severity", "Base severity"],
    ["supply_chain_exposure", "Supply chain exposure"],
    ["blast_radius", "Blast radius"],
  ])("score factor %s reads %s", (source, want) => {
    expect(factorLabel(source)).toBe(want);
  });

  test("empty input is empty, not a crash", () => {
    expect(assetTypeLabel(undefined)).toBe("");
    expect(sourceLabel(null)).toBe("");
    expect(factorLabel("")).toBe("");
    expect(humanize("")).toBe("");
  });
});
