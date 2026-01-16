import { useState, useEffect } from 'react'
import './App.css'
import './modal.css'

const API_URL = 'http://localhost:8000/api/v1'

function App() {
  const [activeTab, setActiveTab] = useState('scan')
  const [targetUrl, setTargetUrl] = useState('')
  const [scanTypes, setScanTypes] = useState(['sql_injection', 'xss', 'idor', 'ssrf'])
  const [isScanning, setIsScanning] = useState(false)
  const [currentScan, setCurrentScan] = useState(null)
  const [vulnerabilities, setVulnerabilities] = useState([])
  const [selectedVuln, setSelectedVuln] = useState(null)
  const [error, setError] = useState(null)
  const [report, setReport] = useState(null)

  useEffect(() => {
    if (currentScan && currentScan.status === 'running') {
      const interval = setInterval(() => {
        checkScanStatus(currentScan.scan_id)
      }, 2000)
      return () => clearInterval(interval)
    }
  }, [currentScan])

  const startScan = async () => {
    if (!targetUrl) {
      setError('Enter a target URL')
      return
    }

    setError(null)
    setIsScanning(true)
    setVulnerabilities([])
    setReport(null)

    try {
      const response = await fetch(`${API_URL}/scans`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target_url: targetUrl,
          scan_types: scanTypes,
          max_depth: 3
        })
      })

      if (!response.ok) {
        const errData = await response.json().catch(() => ({}))
        throw new Error(errData.detail || 'Scan initiation failed')
      }

      const data = await response.json()
      setCurrentScan({
        scan_id: data.scan_id,
        status: 'running',
        target: targetUrl,
        started_at: new Date().toISOString()
      })
      setActiveTab('results')

    } catch (err) {
      setError(err.message || 'Connection failed. Verify the API is running.')
      setIsScanning(false)
    }
  }

  const checkScanStatus = async (scanId) => {
    try {
      const response = await fetch(`${API_URL}/scans/${scanId}`)
      if (response.ok) {
        const data = await response.json()
        setCurrentScan(prev => ({ ...prev, ...data }))

        if (data.status === 'completed') {
          setIsScanning(false)
          fetchVulnerabilities(scanId)
          fetchReport(scanId)
        } else if (data.status === 'failed') {
          setIsScanning(false)
          setError('Scan execution failed')
        }
      }
    } catch (err) {
      console.error('Status check failed:', err)
    }
  }

  const fetchVulnerabilities = async (scanId) => {
    try {
      const response = await fetch(`${API_URL}/scans/${scanId}/vulnerabilities`)
      if (response.ok) {
        const data = await response.json()
        setVulnerabilities(data.vulnerabilities || [])
      }
    } catch (err) {
      console.error('Fetch vulnerabilities failed:', err)
    }
  }

  const fetchReport = async (scanId) => {
    try {
      const response = await fetch(`${API_URL}/scans/${scanId}/report`)
      if (response.ok) {
        const data = await response.json()
        setReport(data)
      }
    } catch (err) {
      console.error('Fetch report failed:', err)
    }
  }

  const fetchVulnDetail = async (vulnId) => {
    try {
      const response = await fetch(`${API_URL}/scans/${currentScan.scan_id}/vulnerabilities/${vulnId}`)
      if (response.ok) {
        const data = await response.json()
        setSelectedVuln(data)
      }
    } catch (err) {
      console.error('Fetch detail failed:', err)
    }
  }

  const toggleScanType = (type) => {
    setScanTypes(prev =>
      prev.includes(type)
        ? prev.filter(t => t !== type)
        : [...prev, type]
    )
  }

  return (
    <div className="app">
      <header className="header">
        <div className="container header-content">
          <div className="logo">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
            <span>BugBountyAI</span>
          </div>
          <nav className="nav">
            <button
              className={`nav-item ${activeTab === 'scan' ? 'active' : ''}`}
              onClick={() => setActiveTab('scan')}
            >
              Scan
            </button>
            <button
              className={`nav-item ${activeTab === 'results' ? 'active' : ''}`}
              onClick={() => setActiveTab('results')}
            >
              Results
            </button>
            <button
              className={`nav-item ${activeTab === 'report' ? 'active' : ''}`}
              onClick={() => setActiveTab('report')}
            >
              Report
            </button>
          </nav>
        </div>
      </header>

      <main className="main container">
        {activeTab === 'scan' && (
          <div className="scan-section fade-in">
            <div className="hero">
              <h1>Vulnerability Assessment</h1>
              <p>Automated security scanning for web applications</p>
            </div>

            <div className="scan-form card">
              <div className="form-group">
                <label>Target URL</label>
                <input
                  type="text"
                  className="input"
                  placeholder="https://example.com"
                  value={targetUrl}
                  onChange={(e) => setTargetUrl(e.target.value)}
                />
              </div>

              <div className="form-group">
                <label>Vulnerability Types</label>
                <div className="scan-types">
                  {[
                    { id: 'sql_injection', label: 'SQL Injection' },
                    { id: 'xss', label: 'XSS' },
                    { id: 'idor', label: 'IDOR' },
                    { id: 'ssrf', label: 'SSRF' }
                  ].map(type => (
                    <button
                      key={type.id}
                      className={`scan-type ${scanTypes.includes(type.id) ? 'active' : ''}`}
                      onClick={() => toggleScanType(type.id)}
                    >
                      {type.label}
                    </button>
                  ))}
                </div>
              </div>

              {error && <div className="error-message">{error}</div>}

              <button
                className="btn btn-primary scan-btn"
                onClick={startScan}
                disabled={isScanning}
              >
                {isScanning ? 'Scanning...' : 'Start Scan'}
              </button>
            </div>
          </div>
        )}

        {activeTab === 'results' && (
          <div className="results-section fade-in">
            {currentScan && (
              <div className="current-scan card">
                <div className="scan-header">
                  <div>
                    <h3>Scan Status</h3>
                    <p className="target-url">{currentScan.target || targetUrl}</p>
                  </div>
                  <span className={`badge badge-${currentScan.status}`}>
                    {currentScan.status}
                  </span>
                </div>

                {currentScan.status === 'running' && (
                  <div className="scan-progress">
                    <div className="progress-bar">
                      <div className="progress-fill"></div>
                    </div>
                    <p>Scanning in progress...</p>
                  </div>
                )}

                {currentScan.status === 'completed' && (
                  <div className="scan-stats grid grid-4">
                    <div className="stat">
                      <span className="stat-value">{currentScan.vulnerabilities_found || 0}</span>
                      <span className="stat-label">Total</span>
                    </div>
                    <div className="stat">
                      <span className="stat-value critical">{vulnerabilities.filter(v => v.severity === 'critical').length}</span>
                      <span className="stat-label">Critical</span>
                    </div>
                    <div className="stat">
                      <span className="stat-value high">{vulnerabilities.filter(v => v.severity === 'high').length}</span>
                      <span className="stat-label">High</span>
                    </div>
                    <div className="stat">
                      <span className="stat-value medium">{vulnerabilities.filter(v => v.severity === 'medium').length}</span>
                      <span className="stat-label">Medium</span>
                    </div>
                  </div>
                )}
              </div>
            )}

            {vulnerabilities.length > 0 && (
              <div className="vulnerabilities">
                <h3>Findings</h3>
                <div className="vuln-list">
                  {vulnerabilities.map((vuln) => (
                    <div
                      key={vuln.id}
                      className="vuln-card card"
                      onClick={() => fetchVulnDetail(vuln.id)}
                    >
                      <div className="vuln-header">
                        <h4>{vuln.title}</h4>
                        <span className={`badge badge-${vuln.severity}`}>
                          {vuln.severity}
                        </span>
                      </div>
                      <div className="vuln-meta">
                        <span className="vuln-type">{vuln.type}</span>
                        {vuln.cvss_score && <span className="cvss">CVSS: {vuln.cvss_score}</span>}
                        {vuln.cwe_id && <span className="cwe">{vuln.cwe_id}</span>}
                      </div>
                      <p className="vuln-desc">{vuln.description}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {selectedVuln && (
              <div className="modal-overlay" onClick={() => setSelectedVuln(null)}>
                <div className="modal" onClick={e => e.stopPropagation()}>
                  <div className="modal-header">
                    <h3>{selectedVuln.title}</h3>
                    <button className="close-btn" onClick={() => setSelectedVuln(null)}>×</button>
                  </div>
                  <div className="modal-content">
                    <div className="detail-row">
                      <span className="label">Severity:</span>
                      <span className={`badge badge-${selectedVuln.severity}`}>{selectedVuln.severity}</span>
                    </div>
                    <div className="detail-row">
                      <span className="label">Type:</span>
                      <span>{selectedVuln.type}</span>
                    </div>
                    <div className="detail-row">
                      <span className="label">Parameter:</span>
                      <code>{selectedVuln.parameter}</code>
                    </div>
                    <div className="detail-row">
                      <span className="label">CVSS:</span>
                      <span>{selectedVuln.cvss_score || 'N/A'}</span>
                    </div>
                    <div className="detail-section">
                      <h4>Description</h4>
                      <p>{selectedVuln.description}</p>
                    </div>
                    <div className="detail-section">
                      <h4>Proof of Concept</h4>
                      <pre>{selectedVuln.proof_of_concept}</pre>
                    </div>
                    <div className="detail-section">
                      <h4>Remediation</h4>
                      <p>{selectedVuln.remediation}</p>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {!currentScan && vulnerabilities.length === 0 && (
              <div className="empty-state">
                <h3>No Results</h3>
                <p>Start a scan to view vulnerability findings</p>
                <button className="btn btn-primary" onClick={() => setActiveTab('scan')}>
                  New Scan
                </button>
              </div>
            )}
          </div>
        )}

        {activeTab === 'report' && (
          <div className="report-section fade-in">
            {report ? (
              <div className="report-content">
                <div className="card">
                  <h3>Assessment Summary</h3>
                  <div className="report-stats grid grid-4">
                    <div className="stat">
                      <span className="stat-value">{report.total_vulnerabilities}</span>
                      <span className="stat-label">Total</span>
                    </div>
                    <div className="stat">
                      <span className="stat-value critical">{report.by_severity?.critical || 0}</span>
                      <span className="stat-label">Critical</span>
                    </div>
                    <div className="stat">
                      <span className="stat-value high">{report.by_severity?.high || 0}</span>
                      <span className="stat-label">High</span>
                    </div>
                    <div className="stat">
                      <span className="stat-value medium">{report.by_severity?.medium || 0}</span>
                      <span className="stat-label">Medium</span>
                    </div>
                  </div>
                </div>

                {report.vulnerabilities?.length > 0 && (
                  <div className="card">
                    <h3>Remediation Priority</h3>
                    <table className="report-table">
                      <thead>
                        <tr>
                          <th>Finding</th>
                          <th>Severity</th>
                          <th>Type</th>
                          <th>Remediation</th>
                        </tr>
                      </thead>
                      <tbody>
                        {report.vulnerabilities.map((v, i) => (
                          <tr key={i}>
                            <td>{v.title}</td>
                            <td><span className={`badge badge-${v.severity}`}>{v.severity}</span></td>
                            <td>{v.type}</td>
                            <td>{v.remediation?.substring(0, 100)}...</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            ) : (
              <div className="empty-state">
                <h3>No Report</h3>
                <p>Complete a scan to generate an assessment report</p>
              </div>
            )}
          </div>
        )}
      </main>

      <footer className="footer">
        <div className="container">
          <p>Only scan targets with proper authorization</p>
        </div>
      </footer>
    </div>
  )
}

export default App
