# SentinelSandbox

Static file triage tool for blue team analysis. SentinelSandbox hashes a file, pulls out strings and indicators of compromise (IOCs), inspects Windows PE files, checks the hash against VirusTotal and gives the file a risk score. IOCs can be exported for the ThreatHunter threat intelligence module.

> Static analysis only. SentinelSandbox never runs the files it analyses.

## Status

Work in progress (MVP).

## Planned features

- File hashing and file type detection
- String extraction
- IOC extraction
- PE header and import analysis
- VirusTotal hash lookup
- Risk scoring
- JSON reports
- IOC export for ThreatHunter

## Part of

Project 5 of my [cyber portfolio](https://github.com/Maliyka-L/Portfolio-showcase).
