import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { ExposureEvidence } from "./FindingDetailPanel";

test("a public repository is source disclosure, never public access", () => {
  render(<ExposureEvidence exposure={{ internet_facing: false, public_repository: true, peers_known: true }} />);
  expect(screen.getByText("public repository (source disclosed)")).toBeInTheDocument();
  expect(screen.queryByText("public access observed")).not.toBeInTheDocument();
});
