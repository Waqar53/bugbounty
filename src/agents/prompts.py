"""
Agent prompts for AI-assisted analysis.
"""


RECONNAISSANCE_PROMPT = """Analyze the following web application data and identify attack surfaces.

Target: {target}
Endpoints: {endpoints}
Technology Stack: {tech_stack}

Identify:
1. High-value targets (authentication, admin, API endpoints)
2. Parameters likely vulnerable to injection
3. Recommended vulnerability tests

Output structured analysis."""


VULNERABILITY_ANALYSIS_PROMPT = """Analyze this security test result.

Type: {vulnerability_type}
Target: {url}
Parameter: {parameter}
Payload: {payload}

Request:
{request}

Response:
{response}

Determine:
1. Is this a valid vulnerability? (boolean)
2. Confidence level (0-100)
3. Severity assessment
4. False positive likelihood

Output as JSON."""


REPORT_PROMPT = """Generate a professional security assessment report.

Target: {target}
Findings: {findings}

Include:
1. Executive summary
2. Technical details
3. Proof of concept
4. Business impact
5. Remediation steps

Format as markdown."""
