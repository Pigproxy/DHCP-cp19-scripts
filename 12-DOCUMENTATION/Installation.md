# Installation

## Windows
Install Python 3.11 or newer from python.org or the Microsoft Store. Open
PowerShell and run:

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install -e .
```

PowerShell scripts may produce limited data for standard users. Elevate an
audit shell only when the team has explicitly authorized the local system
inspection.

## Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -e .
```

## Dependencies
The runtime core uses the Python standard library. openpyxl generates the Excel
handbook and pytest runs tests. PDF parsing is not implemented.
