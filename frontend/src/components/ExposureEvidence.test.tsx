import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { ExposureEvidence } from "./FindingDetailPanel";

test("a public repository is source disclosure, never public access", () => {
  render(<ExposureEvidence exposure={{ internet_facing: false, public_repository: true, peers_known: true }} />);
  expect(screen.getByText("public repository (source disclosed)")).toBeInTheDocument();
  expect(screen.queryByText("public access observed")).not.toBeInTheDocument();
});

test("a finding's public access on a possible-tier resource is possible, never observed", () => {
  render(<ExposureEvidence exposure={{ internet_facing: true, edge_known: true, edge_tier: "possible", public_access: "possible", peers_known: true }} />);
  expect(screen.getByText("public access possible (not confirmed)")).toBeInTheDocument();
  expect(screen.queryByText("public access observed")).not.toBeInTheDocument();
});

test("the pills follow the server's verdict, not internet_facing", () => {
  render(<ExposureEvidence exposure={{ internet_facing: false, edge_known: true, edge_tier: "possible", public_access: "possible", peers_known: true }} />);
  expect(screen.getByText("public access possible (not confirmed)")).toBeInTheDocument();
});

test("internet_facing without an observed verdict is not called observed", () => {
  render(<ExposureEvidence exposure={{ internet_facing: true, edge_known: true, edge_tier: "possible", peers_known: true }} />);
  expect(screen.queryByText("public access observed")).not.toBeInTheDocument();
});

test("confirmed-tier public access is observed", () => {
  render(<ExposureEvidence exposure={{ internet_facing: true, edge_known: true, edge_tier: "confirmed", public_access: "observed", peers_known: true }} />);
  expect(screen.getByText("public access observed")).toBeInTheDocument();
});

test("a privesc peer finding is named for what it is", () => {
  render(<ExposureEvidence exposure={{ internet_facing: false, privesc_peer_finding: true, peers_known: true }} />);
  expect(screen.getByText("privilege-escalation finding")).toBeInTheDocument();
});

test("no privesc peer finding shows nothing, never an unprivileged claim", () => {
  const { container } = render(
    <ExposureEvidence exposure={{ internet_facing: false, privesc_peer_finding: false, peers_known: true }} />,
  );
  expect(container).toBeEmptyDOMElement();
});
