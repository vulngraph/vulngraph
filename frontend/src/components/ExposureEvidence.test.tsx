import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { ExposureEvidence } from "./FindingDetailPanel";

test("a public repository is source disclosure, never public access", () => {
  render(<ExposureEvidence exposure={{ internet_facing: false, public_repository: true, peers_known: true }} />);
  expect(screen.getByText("public repository (source disclosed)")).toBeInTheDocument();
  expect(screen.queryByText("public access observed")).not.toBeInTheDocument();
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
