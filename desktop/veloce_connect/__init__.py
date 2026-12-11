"""Veloce Connect: scan history, CBOM enrichment and delivery for qSearch.

Used by Veloce Desktop for scheduled discovery (scans run by the operating
system scheduler, also while the application is closed), the comparison
of each scan with the previous one, the CycloneDX 1.6 CBOM written into
every report, and delivery ("Migrate") to Splunk, Microsoft Sentinel,
SonarQube and CBOM consumers such as SandboxAQ AQtive Guard.

Standard library only, so the PyInstaller build needs nothing new.
"""

__version__ = "1.3.0"
