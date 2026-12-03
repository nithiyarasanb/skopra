import { beforeEach, describe, expect, it } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { SecurityPage } from "@/pages/SecurityPage";
import { AuthorLicenseSettings } from "@/components/settings/AuthorLicenseSettings";
import { DEFAULT_FEATURES, useFeatureStore } from "@/store/useFeatureStore";
import { useSkopraStore } from "@/store/useSkopraStore";

describe("Security Antivirus, CVE Recommendations & Author License UI", () => {
  beforeEach(() => {
    useFeatureStore.setState({ features: DEFAULT_FEATURES.map((f) => ({ ...f })) });
    useSkopraStore.setState({
      authorLicense: {
        authorName: "Nithiyarasan",
        email: "nithiyarasan@tible.com",
        githubUrl: "https://github.com/nithiyarasanb",
        linkedinUrl: null,
        websiteUrl: null,
        otherProfiles: [],
        repositoryUrl: "https://github.com/nithiyarasanb/skopra",
        licenseId: "Apache-2.0",
        licenseName: "Apache License, Version 2.0",
        copyrightNotice: "Copyright 2026 Nithiyarasan",
        tagline: "See everything. Miss nothing.",
      },
      securityOverview: {
        clamav: {
          installed: false,
          clamdRunning: false,
          clamscanPath: null,
          freshclamPath: null,
          signatureVersion: null,
          signatureUpdatedAt: null,
          setupCommand: "sudo apt update && sudo apt install -y clamav clamav-daemon && sudo freshclam",
        },
        scheduleEnabled: true,
        scheduleMode: "daily",
        nextRunAt: new Date().toISOString(),
        lastRun: null,
        recentRuns: [],
        avFindings: [
          {
            id: "av-1",
            runId: "run-1",
            detectedAt: new Date().toISOString(),
            engine: "Skopra Native Heuristics",
            ruleName: "EICAR-Test-Signature",
            severity: "critical",
            filePath: "/tmp/eicar.com",
            sha256: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            summary: "Detected standard AV EICAR signature.",
            recommendation: "Quarantine immediately if created unexpectedly.",
            fixCommand: null,
            quarantined: false,
            quarantinePath: null,
          },
        ],
        cveFindings: [
          {
            id: "cve-1",
            runId: "run-1",
            detectedAt: new Date().toISOString(),
            cveId: "CVE-2026-0001",
            packageName: "openssl",
            installedVersion: "3.0.13-0ubuntu3",
            fixedVersion: "3.0.13-0ubuntu3.4",
            severity: "high",
            cvssScore: 7.5,
            summary: "Security update available via apt: openssl",
            hasFix: true,
            fixCommand: "sudo apt-get update && sudo apt-get install --only-upgrade -y openssl",
            recommendation: "Upgrade openssl to 3.0.13-0ubuntu3.4 and restart services.",
            source: "apt-security",
          },
        ],
        cveFixableCount: 1,
        cveCriticalCount: 1,
      },
    });
  });

  it("renders ClamAV guidance, AV quarantine confirmation, and CVE fix recommendations", () => {
    render(<SecurityPage />);

    expect(screen.getByTestId("clamav-setup-banner")).toBeInTheDocument();
    expect(screen.getByTestId("av-findings-panel")).toHaveTextContent("EICAR-Test-Signature");
    expect(screen.getByTestId("cve-recommendations-card")).toHaveTextContent("CVE-2026-0001");

    // Clicking Quarantine opens confirmation modal cleanly
    fireEvent.click(screen.getByTestId("quarantine-btn-av-1"));
    expect(screen.getByText("Confirm File Quarantine")).toBeInTheDocument();
  });

  it("renders Author Nithiyarasan and registered Apache-2.0 License card", () => {
    render(<AuthorLicenseSettings />);
    const sec = screen.getByTestId("author-license-section");
    expect(sec).toHaveTextContent("Nithiyarasan");
    expect(sec).toHaveTextContent("Apache-2.0");
    expect(sec).toHaveTextContent("Copyright 2026 Nithiyarasan");
  });
});
