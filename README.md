# Python Antivirus Scanner

A modern antivirus scanner with quarantine management, cloud lookups (VirusTotal + MetaDefender), and local signature checking - all in a single Python file.

## Features

- **Multi-engine scanning**:
  - Local SHA256 signature database
  - VirusTotal integration (hash lookup + file upload)
  - MetaDefender integration (hash lookup)
  
- **Quarantine system**:
  - Secure file isolation with metadata tracking
  - Restore/delete functionality

- **Modern UI**:
  - Dark/light mode toggle
  - Responsive sidebar navigation

- **Smart features**:
  - Auto-upload unknown files to VirusTotal
  - Rate limit handling
  - Exportable scan results

