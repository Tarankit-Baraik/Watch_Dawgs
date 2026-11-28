export default function About() {
  return (
    <>
      <h1>Data &amp; methodology</h1>
      <section>
        <h2>What a finding means</h2>
        <p>
          A finding means a package version listed in an SBOM falls inside an OSV advisory&apos;s affected range. It means the vulnerable code is{" "}
          <b>present</b>, not that it is reachable or exploitable in this application.
        </p>
      </section>
      <section>
        <h2>Sources</h2>
        <ul>
          <li><b>OSV.dev</b> per-ecosystem dumps: package matching, affected ranges and fixed versions. Matching is checked against the OSV.dev API.</li>
          <li><b>NVD</b>: CVSS enrichment only, never matching.</li>
          <li><b>FIRST EPSS</b>: daily exploitation probability. <b>CISA KEV</b>: known-exploited flag and date added.</li>
        </ul>
        <p className="muted">Snapshot ages are on the Overview page. Every scan records the snapshot hashes it used.</p>
      </section>
      <section>
        <h2>Scoring policy v1</h2>
        <p className="mono">S = CVSS/10 · E = 1 if KEV else min(1, √EPSS) · V = 0.35·S + 0.65·E · C = criticality × exposure × scope · Risk = 100·V·C</p>
        <p>
          Bands: P0 ≥ 80, P1 60–79, P2 40–59, P3 below 40. Known-exploited, internet-facing runtime findings are always P0.
          Missing inputs use documented defaults, and every default is listed as an assumption.
          The weights are a documented judgment, not a trained model.
        </p>
      </section>
      <section>
        <h2>Explanations</h2>
        <p>
          The model gets no tools. Code supplies the finding facts and the matched advisory text, and writes the recommended fix.
          An explanation is shown only if it passes a deterministic grounding check; otherwise a template built from the same evidence is shown, with the reason.
        </p>
      </section>
      <section>
        <h2>Limitations</h2>
        <ul>
          <li>Presence is not reachability, so risk is overstated without call-graph analysis.</li>
          <li>Demo asset context (criticality, exposure, team) is synthetic.</li>
          <li>Only PyPI, npm, Maven and Go are matched; vendor products are not covered.</li>
          <li>The X-Actor identity is a demo convenience, not authentication.</li>
        </ul>
      </section>
    </>
  );
}
