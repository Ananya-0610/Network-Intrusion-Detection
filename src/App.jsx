import React, { useMemo, useRef, useState } from "react";
import "./App.css";

// IMPORTANT: Your FastAPI backend is running on port 8002.
const API_URL = "http://127.0.0.1:8002";

function App() {
  const [page, setPage] = useState("upload");
  const [file, setFile] = useState(null);
  const [analysis, setAnalysis] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("ALL");
  const [selectedRecord, setSelectedRecord] = useState(null);
  const [dragging, setDragging] = useState(false);

  const fileInput = useRef(null);

  // Select and validate CSV file
  const chooseFile = (selectedFile) => {
    if (!selectedFile) return;

    setError("");

    if (!selectedFile.name.toLowerCase().endsWith(".csv")) {
      setError("Please upload a CSV file.");
      return;
    }

    if (selectedFile.size > 25 * 1024 * 1024) {
      setError("File size must be below 25 MB.");
      return;
    }

    setFile(selectedFile);
  };

  // Run intrusion detection
  const runAnalysis = async () => {
    if (!file) {
      setError("Please select a CSV file first.");
      return;
    }

    setLoading(true);
    setError("");

    try {
      const formData = new FormData();
      formData.append("file", file);

      const response = await fetch(
        `${API_URL}/analyze-upload`,
        {
          method: "POST",
          body: formData,
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail || "Unable to analyze the uploaded file."
        );
      }

      // Store the complete backend response.
      setAnalysis(data);

      // Move to the separate results page.
      setPage("results");
      setSearch("");
      setFilter("ALL");
      setSelectedRecord(null);

    } catch (err) {
      setError(
        `${err.message} Please check whether your backend is running on port 8002.`
      );
    } finally {
      setLoading(false);
    }
  };

  // Start a new analysis
  const startNewAnalysis = () => {
    setPage("upload");
    setFile(null);
    setAnalysis(null);
    setError("");
    setSelectedRecord(null);

    if (fileInput.current) {
      fileInput.current.value = "";
    }
  };

  /*
    IMPORTANT:
    These fields should match the JSON response returned
    by your FastAPI /analyze-upload endpoint.

    This code supports common response formats.
  */

  const records =
    analysis?.records ||
    analysis?.results ||
    analysis?.predictions ||
    [];

  const summary =
    analysis?.summary ||
    analysis?.statistics ||
    {};

  const totalRecords =
    summary.total ??
    summary.total_records ??
    analysis?.total_records ??
    records.length;

  const attackCount =
    summary.predicted_attack ??
    summary.predicted_attacks ??
    summary.attack_count ??
    records.filter((r) =>
      String(
        r.prediction ??
        r.predicted_label ??
        r.result ??
        r.label
      ).toLowerCase().includes("attack")
    ).length;

  const normalCount =
    summary.predicted_normal ??
    summary.normal_count ??
    summary.normal_records ??
    totalRecords - attackCount;

  const accuracy =
    summary.accuracy ??
    analysis?.accuracy ??
    analysis?.evaluation?.accuracy;

  const hasLabels =
    analysis?.has_labels ??
    summary.has_labels ??
    analysis?.evaluation?.has_labels ??
    false;

  const accuracyValue =
    accuracy == null
      ? null
      : Number(accuracy) <= 1
        ? Number(accuracy) * 100
        : Number(accuracy);

  // Normalize individual records for display.
  const formattedRecords = records.map((record, index) => {
    const prediction =
      record.prediction ??
      record.predicted_label ??
      record.predicted ??
      record.result ??
      record.label;

    const predictionText = String(prediction).toLowerCase();

    const isAttack =
      prediction === 1 ||
      prediction === "1" ||
      predictionText.includes("attack") ||
      predictionText.includes("malicious");

    const probability =
      record.attack_probability ??
      record.attack_prob ??
      record.probability ??
      record.attack_confidence;

    return {
      ...record,

      record_id:
        record.record_id ??
        record.id ??
        record.index ??
        index + 1,

      proto:
        record.proto ??
        record.protocol ??
        "—",

      service:
        record.service ??
        "—",

      state:
        record.state ??
        "—",

      result: isAttack ? "ATTACK" : "NORMAL",

      attack_probability:
        probability == null
          ? null
          : Number(probability) <= 1
            ? Number(probability) * 100
            : Number(probability),
    };
  });

  // Search and filter records
  const visibleRecords = useMemo(() => {
    const term = search.toLowerCase().trim();

    return formattedRecords.filter((record) => {
      const matchesFilter =
        filter === "ALL" ||
        (filter === "ATTACK" &&
          record.result === "ATTACK") ||
        (filter === "NORMAL" &&
          record.result === "NORMAL");

      const matchesSearch = [
        record.record_id,
        record.proto,
        record.service,
        record.state,
      ].some((value) =>
        String(value ?? "")
          .toLowerCase()
          .includes(term)
      );

      return matchesFilter && matchesSearch;
    });
  }, [formattedRecords, search, filter]);

  // Export currently displayed records
  const exportCSV = () => {
    if (!formattedRecords.length) {
      setError("No individual records are available to export.");
      return;
    }

    const columns = [
      "record_id",
      "proto",
      "service",
      "state",
      "result",
      "attack_probability",
    ];

    const csvRows = [
      columns.join(","),

      ...visibleRecords.map((record) =>
        columns
          .map((column) =>
            `"${String(record[column] ?? "").replace(/"/g, '""')}"`
          )
          .join(",")
      ),
    ];

    const blob = new Blob(
      [csvRows.join("\n")],
      { type: "text/csv;charset=utf-8;" }
    );

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = "intrusion_detection_results.csv";
    link.click();

    URL.revokeObjectURL(url);
  };

  const percentage = (value) => {
    return totalRecords > 0
      ? ((value / totalRecords) * 100).toFixed(1)
      : "0.0";
  };

  return (
    <div className="app-shell">

      {/* HEADER */}

      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">⌁</div>

          <div>
            <h3>NETWORK INTRUSION DETECTION</h3>
            <p>Machine Learning Based Security Analysis</p>
          </div>
        </div>

        <div className="system-status">
          <span className="status-dot"></span>
          System Ready
        </div>
      </header>

      {/* PAGE 1: UPLOAD */}

      {page === "upload" && (
        <main className="upload-page">

          <div className="eyebrow">
            UNSW-NB15 DATASET ANALYSIS
          </div>

          <h1>Analyze Your Network Traffic</h1>

          <p className="page-intro">
            Upload your network traffic CSV file.
            Our machine learning system will analyze
            the records and identify normal traffic
            and possible cyber attacks.
          </p>

          <div
            className={`drop-zone ${dragging ? "dragging" : ""}`}

            onDragOver={(event) => {
              event.preventDefault();
              setDragging(true);
            }}

            onDragLeave={() => setDragging(false)}

            onDrop={(event) => {
              event.preventDefault();
              setDragging(false);
              chooseFile(event.dataTransfer.files[0]);
            }}

            onClick={() => fileInput.current.click()}
          >

            <input
              ref={fileInput}
              type="file"
              accept=".csv"
              hidden
              onChange={(event) =>
                chooseFile(event.target.files[0])
              }
            />

            <div className="upload-icon">↑</div>

            <h2>Drag and drop your CSV file here</h2>

            <p>
              or <span>browse files</span> from your computer
            </p>

            <small>
              CSV format · Maximum file size: 25 MB
            </small>

            {file && (
              <div className="selected-file">
                ✓ {file.name}
              </div>
            )}

          </div>

          <div className="upload-actions">

            <button
              className="button primary"
              onClick={runAnalysis}
              disabled={!file || loading}
            >
              {loading
                ? "ANALYZING..."
                : "RUN INTRUSION DETECTION"}
            </button>

            <button
              className="button secondary"
              onClick={() => {
                setFile(null);
                setError("");

                if (fileInput.current) {
                  fileInput.current.value = "";
                }
              }}
            >
              CLEAR
            </button>

          </div>

          {loading && (
            <p className="loading-note">
              Analyzing your network traffic. Please wait...
            </p>
          )}

          {error && (
            <div className="error-message">
              {error}
            </div>
          )}

          <div className="info-note">
            <strong>How does it work?</strong>

            <p>
              Upload your CSV file, run the detection process,
              and view the analysis on a separate results page.
              You can also search, filter, and export the results.
            </p>
          </div>

        </main>
      )}

      {/* PAGE 2: ANALYSIS */}

      {page === "results" && analysis && (
        <main className="results-page">

          <div className="results-heading">

            <div>
              <div className="eyebrow">
                ANALYSIS COMPLETE
              </div>

              <h1>Network Traffic Analysis</h1>

              <p className="page-intro">
                File: {analysis.filename || file?.name}
                {" · "}
                {totalRecords} records analyzed
              </p>
            </div>

            <div className="heading-actions">

              <button
                className="button secondary"
                onClick={startNewAnalysis}
              >
                ← NEW ANALYSIS
              </button>

              <button
                className="button primary"
                onClick={exportCSV}
              >
                ↓ EXPORT CSV
              </button>

            </div>
          </div>

          {/* SUMMARY CARDS */}

          <section className="metric-grid">

            <Metric
              label="TOTAL RECORDS ANALYZED"
              value={totalRecords}
              note="Records in your uploaded file"
              color="blue"
            />

            <Metric
              label="POSSIBLE ATTACKS FOUND"
              value={attackCount}
              note={`${percentage(attackCount)}% of total records`}
              color="red"
            />

            <Metric
              label="NORMAL TRAFFIC FOUND"
              value={normalCount}
              note={`${percentage(normalCount)}% of total records`}
              color="green"
            />

            <Metric
              label="MODEL ACCURACY"
              value={
                hasLabels && accuracyValue !== null
                  ? `${accuracyValue.toFixed(2)}%`
                  : "N/A"
              }
              note={
                hasLabels
                  ? "Compared with actual labels"
                  : "Actual labels not available in this file"
              }
              color="cyan"
            />

          </section>

          {/* DISTRIBUTION AND PERFORMANCE */}

          <section className="two-column">

            <div className="content-card">

              <h2>Prediction Distribution</h2>

              <TrafficBar
                label="Normal Traffic"
                count={normalCount}
                total={totalRecords}
                color="green"
              />

              <TrafficBar
                label="Possible Attack Traffic"
                count={attackCount}
                total={totalRecords}
                color="red"
              />

              <p className="help-text">
                This chart shows how the model classified
                the uploaded network traffic records.
              </p>

            </div>

            <div className="content-card">

              <h2>Model Performance</h2>

              {hasLabels ? (
                <div className="performance-list">

                  <SimpleStat
                    label="Correct predictions"
                    value={
                      summary.correct ??
                      summary.correct_predictions ??
                      "—"
                    }
                  />

                  <SimpleStat
                    label="Precision"
                    value={formatMetric(summary.precision)}
                  />

                  <SimpleStat
                    label="Recall"
                    value={formatMetric(summary.recall)}
                  />

                  <SimpleStat
                    label="F1 Score"
                    value={formatMetric(
                      summary.f1_score ?? summary.f1
                    )}
                  />

                </div>
              ) : (
                <p className="help-text">
                  Actual labels were not provided in this CSV.
                  The system can make predictions, but cannot
                  calculate accuracy against actual results.
                </p>
              )}

            </div>

          </section>

          {/* RECORD TABLE */}

          <section className="content-card table-card">

            <div className="table-heading">

              <div>
                <h2>Individual Record Results</h2>

                <p className="help-text">
                  Select a record to view more details.
                </p>
              </div>

              <input
                type="search"
                className="search-input"
                placeholder="Search records..."
                value={search}
                onChange={(event) =>
                  setSearch(event.target.value)
                }
              />

            </div>

            <div className="filter-row">

              <button
                className={filter === "ALL" ? "filter active" : "filter"}
                onClick={() => setFilter("ALL")}
              >
                All Records
              </button>

              <button
                className={filter === "ATTACK" ? "filter active" : "filter"}
                onClick={() => setFilter("ATTACK")}
              >
                Possible Attacks
              </button>

              <button
                className={filter === "NORMAL" ? "filter active" : "filter"}
                onClick={() => setFilter("NORMAL")}
              >
                Normal Traffic
              </button>

            </div>

            <div className="table-scroll">

              <table>

                <thead>
                  <tr>
                    <th>Record No.</th>
                    <th>Protocol</th>
                    <th>Service</th>
                    <th>Connection State</th>
                    <th>Prediction</th>
                    <th>Attack Probability</th>
                  </tr>
                </thead>

                <tbody>

                  {visibleRecords.map((record, index) => (

                    <tr
                      key={index}
                      onClick={() => setSelectedRecord(record)}
                    >

                      <td>{record.record_id}</td>
                      <td>{record.proto}</td>
                      <td>{record.service}</td>
                      <td>{record.state}</td>

                      <td>
                        <span
                          className={
                            record.result === "ATTACK"
                              ? "badge attack"
                              : "badge normal"
                          }
                        >
                          {record.result === "ATTACK"
                            ? "POSSIBLE ATTACK"
                            : "NORMAL"}
                        </span>
                      </td>

                      <td>
                        {record.attack_probability == null
                          ? "—"
                          : `${record.attack_probability.toFixed(1)}%`}
                      </td>

                    </tr>

                  ))}

                </tbody>

              </table>

              {visibleRecords.length === 0 && (
                <div className="empty-state">
                  No records found.
                </div>
              )}

            </div>

            <p className="help-text">
              Attack probability is the model's estimated
              confidence, not a guarantee that an attack occurred.
            </p>

          </section>

        </main>
      )}

      <footer className="footer">
        NETWORK INTRUSION DETECTION SYSTEM · UNSW-NB15
      </footer>

      {/* RECORD DETAILS POPUP */}

      {selectedRecord && (

        <div
          className="modal-overlay"
          onClick={() => setSelectedRecord(null)}
        >

          <div
            className="detail-modal"
            onClick={(event) => event.stopPropagation()}
          >

            <div className="modal-heading">

              <div>
                <h2>Record Details</h2>
                <p>Information about the selected record.</p>
              </div>

              <button
                className="button secondary"
                onClick={() => setSelectedRecord(null)}
              >
                CLOSE ✕
              </button>

            </div>

            <div className="detail-grid">

              <Detail
                label="Record Number"
                value={selectedRecord.record_id}
              />

              <Detail
                label="Prediction"
                value={selectedRecord.result}
              />

              <Detail
                label="Protocol"
                value={selectedRecord.proto}
              />

              <Detail
                label="Service"
                value={selectedRecord.service}
              />

              <Detail
                label="Connection State"
                value={selectedRecord.state}
              />

              <Detail
                label="Attack Probability"
                value={
                  selectedRecord.attack_probability == null
                    ? "—"
                    : `${selectedRecord.attack_probability.toFixed(2)}%`
                }
              />

              <Detail
                label="Anomaly Score"
                value={
                  selectedRecord.anomaly_score ??
                  selectedRecord.anomalyScore ??
                  "—"
                }
              />

            </div>

            <p className="help-text">
              Closing this window will not remove your analysis.
            </p>

          </div>

        </div>

      )}

    </div>
  );
}


// SUMMARY CARD

function Metric({ label, value, note, color }) {
  return (
    <div className="metric-card">

      <div className="metric-label">
        {label}
      </div>

      <div className={`metric-value ${color}`}>
        {value}
      </div>

      <div className="metric-note">
        {note}
      </div>

    </div>
  );
}


// DISTRIBUTION BAR

function TrafficBar({ label, count, total, color }) {
  const percentage =
    total > 0 ? (count / total) * 100 : 0;

  return (
    <div className="traffic-bar-block">

      <div className="traffic-bar-label">
        <span>{label}</span>

        <strong>
          {count} ({percentage.toFixed(1)}%)
        </strong>
      </div>

      <div className="bar-track">

        <div
          className={`bar-fill ${color}`}
          style={{ width: `${percentage}%` }}
        />

      </div>

    </div>
  );
}


// PERFORMANCE ITEM

function SimpleStat({ label, value }) {
  return (
    <div className="simple-stat">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}


// DETAIL ITEM

function Detail({ label, value }) {
  return (
    <div className="detail-item">
      <small>{label}</small>
      <strong>{String(value)}</strong>
    </div>
  );
}


// FORMAT METRICS

function formatMetric(value) {
  if (value == null) return "—";

  const number = Number(value);

  return (
    number <= 1
      ? number * 100
      : number
  ).toFixed(2) + "%";
}

export default App;