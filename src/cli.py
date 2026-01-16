"""BugBountyAI CLI Interface"""

import click
import asyncio
from loguru import logger


@click.group()
def cli():
    """🔐 BugBountyAI - AI-Powered Security Scanner"""
    pass


@cli.command()
@click.argument('url')
@click.option('--depth', default=3, help='Max crawl depth')
@click.option('--types', '-t', multiple=True, help='Vulnerability types (sql_injection, xss, idor, ssrf)')
def scan(url, depth, types):
    """Start a security scan on a target URL"""
    
    click.echo(f"🚀 Starting scan on {url}")
    click.echo(f"   Max depth: {depth}")
    click.echo(f"   Scan types: {list(types) if types else 'all'}")
    
    async def run():
        from src.database.init_db import init_database
        from src.database.repositories import TargetRepository, ScanRepository
        from src.agents.orchestrator import ScanOrchestrator
        
        # Initialize database
        try:
            init_database()
        except Exception as e:
            click.echo(f"⚠️  Database warning: {e}")
        
        # Create target and scan
        try:
            target_repo = TargetRepository()
            target = await target_repo.create(name=url, url=url)
            
            scan_repo = ScanRepository()
            scan = await scan_repo.create(
                target_id=target.id,
                scan_types=list(types) if types else None
            )
            
            click.echo(f"📋 Scan ID: {scan.id}")
            
            # Run scan
            orchestrator = ScanOrchestrator(scan.id)
            result = await orchestrator.execute_scan(
                url,
                list(types) if types else None,
                depth
            )
            
            # Print results
            click.echo("\n" + "="*50)
            click.echo("🎯 SCAN RESULTS")
            click.echo("="*50)
            click.echo(f"Status: {result['status']}")
            click.echo(f"Duration: {result['duration_seconds']:.2f}s")
            click.echo(f"Endpoints Scanned: {result['endpoints_scanned']}")
            click.echo(f"Vulnerabilities Found: {result['vulnerabilities_found']}")
            
            if result.get('report', {}).get('statistics'):
                stats = result['report']['statistics']
                click.echo(f"\n📊 By Severity:")
                click.echo(f"   Critical: {stats.get('critical', 0)}")
                click.echo(f"   High: {stats.get('high', 0)}")
                click.echo(f"   Medium: {stats.get('medium', 0)}")
                click.echo(f"   Low: {stats.get('low', 0)}")
            
        except Exception as e:
            click.echo(f"❌ Error: {e}")
            raise
    
    asyncio.run(run())


@cli.command()
@click.argument('scan_id', type=int)
def status(scan_id):
    """Check status of a scan"""
    
    async def run():
        from src.database.repositories import ScanRepository
        
        scan_repo = ScanRepository()
        scan = await scan_repo.get_by_id(scan_id)
        
        if not scan:
            click.echo(f"❌ Scan {scan_id} not found")
            return
        
        click.echo(f"Scan ID: {scan.id}")
        click.echo(f"Status: {scan.status.value}")
        click.echo(f"Vulnerabilities: {scan.vulnerabilities_found}")
        click.echo(f"Started: {scan.started_at}")
        click.echo(f"Completed: {scan.completed_at}")
    
    asyncio.run(run())


@cli.command()
@click.argument('scan_id', type=int)
def report(scan_id):
    """Generate report for a scan"""
    
    async def run():
        from src.database.repositories import VulnerabilityRepository
        from src.agents.report_generator import ReportGenerator
        
        vuln_repo = VulnerabilityRepository()
        vulns_data = await vuln_repo.get_by_scan(scan_id)
        
        if not vulns_data:
            click.echo(f"No vulnerabilities found for scan {scan_id}")
            return
        
        # Convert to VulnerabilityResult objects for report generator
        from src.scanners.base_scanner import VulnerabilityResult, VulnerabilityType, SeverityLevel
        
        vulns = []
        for v in vulns_data:
            try:
                vuln_type = VulnerabilityType(v.vulnerability_type)
            except:
                vuln_type = VulnerabilityType.SQL_INJECTION
            
            try:
                severity = SeverityLevel(v.severity)
            except:
                severity = SeverityLevel.MEDIUM
            
            vulns.append(VulnerabilityResult(
                found=True,
                vulnerability_type=vuln_type,
                severity=severity,
                confidence=v.ai_confidence_score or 0.8,
                title=v.title,
                description=v.description,
                proof_of_concept=v.proof_of_concept or "",
                request=v.request_data or "",
                response=v.response_data or "",
                remediation=v.remediation or "",
                cvss_score=v.cvss_score,
                cwe_id=v.cwe_id
            ))
        
        report_gen = ReportGenerator()
        report = await report_gen.generate_technical_report(vulns)
        
        click.echo(report)
    
    asyncio.run(run())


@cli.command()
def init():
    """Initialize the database"""
    from src.database.init_db import init_database
    
    try:
        init_database()
        click.echo("✅ Database initialized successfully")
    except Exception as e:
        click.echo(f"❌ Database initialization failed: {e}")


@cli.command()
def serve():
    """Start the API server"""
    import uvicorn
    
    click.echo("🚀 Starting BugBountyAI API server...")
    uvicorn.run("src.main:app", host="0.0.0.0", port=8000, reload=True)


if __name__ == '__main__':
    cli()
