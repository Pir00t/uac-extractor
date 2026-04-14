# UAC Extractor

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macOS-lightgrey)
![DFIR](https://img.shields.io/badge/use--case-DFIR-critical)

A DFIR Python tool for safely extracting **UAC (Unix-like Artifacts Collector)** archives.

This tool was developed based on years of handling UAC archives in active investigations. It is specifically built to address the real-world nuances and failures encountered during the forensic collection and analysis lifecycle - prioritizing data integrity even when dealing with non-standard or partially damaged artifacts.

Unlike standard extraction tools, UAC Extractor is designed to operate safely on untrusted forensic artifacts without risking contamination of the analysis environment.

---

## 🔍 Overview

UAC Extractor processes `.tar.gz` archives produced by UAC while prioritizing:

* **Safety** – Prevents unsafe file restoration (e.g., malicious symlinks).
* **Resilience** – Continues extraction even if archives are partially corrupted.
* **Auditability** – Detailed logs and optional forensic manifests.
* **Flexibility** – Profiles and filters for different investigation workflows.

---

## ⚙️ Core Mechanics

### 🛡️ DFIR-Safe Extraction

To maintain the integrity of the analysis workstation, this tool never restores active links:

* **Transformation:** Symlinks and hardlinks are captured as metadata in `.symlink` or `.hardlink` text files rather than being restored as active filesystem objects.
* **Traversal Protection:** Unsafe links (absolute paths like `/etc/` or path traversal like `../`) are explicitly blocked and logged.
* **Isolation:** Prevents unintended filesystem modifications outside the designated extraction directory.

### 🩹 Resilience & Corruption Handling

The tool is designed to **salvage as much data as possible** from unstable or truncated collections:

* **Member-by-Member Processing:** If the tool encounters a CRC error, unexpected EOF, or truncated stream, it logs the specific bad member and attempts to continue with the next valid entry.
* **Audit Trail:** Every corruption event is recorded in a per-archive log for chain-of-custody documentation.

---

## 🎯 Extraction Profiles

| Profile    | Description                                        |
| ---------- | -------------------------------------------------- |
| `quick`    | Fast triage (skip nested `.gz`, no disk checks)    |
| `full`     | Default balanced extraction                        |
| `forensic` | Verbose + largest file analysis + SHA-256 manifest |

---

## 📦 Requirements & Installation

* **Python:** 3.9+
* **Dependencies:** None (uses standard library only)

```bash
git clone https://github.com/Pir00t/uac-extractor.git
cd uac-extractor
python3 uac_extractor.py --help
```

---

## ⚡ Quick Start

> **NOTE** Default behaviour:  
> Running the script without filters will scan the target directory (default: current directory) for UAC `.tar.gz` archives and prompt for selection if any are found.

```bash
python3 uac_extractor.py -d . -a --profile full
```

> 💡 Tip: Use `--dry-run` first to preview what will be extracted.

---

## 🧑‍💻 Usage Examples

### Standard Forensic Extraction

```bash
python3 uac_extractor.py -d /path/to/archives -a --profile forensic
```

### Quick Triage (Skip Nested Expansion)

```bash
python3 uac_extractor.py -d . -a --profile quick
```

### Targeted Filtering & Exclusions

```bash
python3 uac_extractor.py -d . -p "uac-server-*" --exclude logs --exclude "*.bin"
```

> ⚠️ **Important – `--exclude` behaviour**
>
> The `--exclude` option matches against **individual path components** (directory names or filenames), not the full path string.
>
> This means:
>
> * `--exclude logs` skips paths where `logs` is a **directory or filename**
> * It will **NOT** match substrings like `system_logs_backup`
> * Wildcards are supported:
>
>   * `--exclude "*.bin"` skips all `.bin` files
>
> This avoids accidental over-filtering common in substring-based exclusion approaches.

---

### Dry Run (Preview Actions)

```bash
python3 uac_extractor.py -d . -a --dry-run
```

---

## 📊 Output Structure

For each processed archive, the tool generates:

* **Extracted Files:** `uac-<hostname>-<timestamp>/`
* **Archive Log:** `uac-<hostname>-<timestamp>.log` (Detailed audit trail of links and errors)
* **Forensic Manifest:** `uac-<hostname>-<timestamp>.manifest.sha256` (SHA-256 hashes of all extracted content)
* **Global Log:** `uac_extract.log` (Summary of the entire session)

---

## 🚧 Limitations & Future Improvements

* Single-threaded (large archives may take time to process)
* Designed specifically for UAC archive structures (not a general-purpose extractor)

Future work may include:

* Parallel extraction
* JSON output for automation pipelines
* Integration with DFIR tools (Plaso, Timesketch)

---

## 🤝 Credits & Acknowledgments

This tool is a companion utility for **[UAC (Unix-like Artifacts Collector)](https://github.com/tclahr/uac)**, created by Thiago Lahr. 

UAC Extractor is not affiliated with the official UAC project but is designed to enhance the forensic workflow by providing a safe and resilient way to handle its output archives.

**Note on AI**: The general inner workings, forensic logic, and design of this tool are based on my personal experiences in the field. I utilized Claude and ChatGPT to help streamline and refine my original code for better efficiency and readability.

---

## 📜 License

This project is licensed under the **MIT License**.