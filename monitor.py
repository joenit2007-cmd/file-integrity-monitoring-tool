
import hashlib
import json
from datetime import datetime
from pathlib import Path

# Project settings
WATCH_FOLDER = Path("monitored_files")
BASELINE_FILE = Path("baseline.json")
REPORT_FILE = Path("security_report.txt")


def get_hash(file_path):
    """Calculate the SHA-256 hash of a file."""
    sha256 = hashlib.sha256()

    with file_path.open("rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def scan_files():
    """Collect hashes of all files in the watched folder."""
    results = {}

    for path in WATCH_FOLDER.rglob("*"):
        if path.is_file():
            relative_path = str(path.relative_to(WATCH_FOLDER))

            try:
                results[relative_path] = get_hash(path)
            except OSError as error:
                print(f"Could not read {relative_path}: {error}")

    return results


def load_baseline():
    """Load previously saved file hashes."""
    if not BASELINE_FILE.exists():
        return None

    try:
        with BASELINE_FILE.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, json.JSONDecodeError):
        print("Error: baseline file could not be read.")
        return None


def save_baseline(current_files):
    """Save the current hashes as the baseline."""
    with BASELINE_FILE.open("w", encoding="utf-8") as file:
        json.dump(current_files, file, indent=4)


def main():
    WATCH_FOLDER.mkdir(exist_ok=True)

    scan_time = datetime.now().astimezone().strftime(
        "%Y-%m-%d %H:%M:%S %Z"
    )

    current_files = scan_files()
    old_files = load_baseline()

    # First run: establish the original baseline.
    if old_files is None:
        save_baseline(current_files)
        print("Baseline created successfully!")
        print(f"Files recorded: {len(current_files)}")
        print(f"Scan time: {scan_time}")
        print("Run the program again later to check for changes.")
        return

    events = []

    # Detect new and modified files.
    for name, current_hash in current_files.items():
        if name not in old_files:
            events.append((name, "NEW FILE"))
        elif current_hash != old_files[name]:
            events.append((name, "MODIFIED"))

    # Detect deleted files.
    for name in old_files:
        if name not in current_files:
            events.append((name, "DELETED"))

    report_lines = [
        "FILE INTEGRITY MONITOR REPORT",
        "=" * 32,
        f"Scan time: {scan_time}",
        f"Files currently present: {len(current_files)}",
        f"Changes detected: {len(events)}",
        "",
    ]

    if events:
        for name, status in events:
            report_lines.extend([
                f"File: {name}",
                f"Status: {status}",
                f"Detected at: {scan_time}",
                "-" * 32,
            ])
    else:
        report_lines.append("No changes detected.")

    report = "\n".join(report_lines)

    # Append each scan result to the report.
    with REPORT_FILE.open("a", encoding="utf-8") as file:
        file.write(report + "\n\n")

    print(report)
    print(f"\nReport saved to: {REPORT_FILE}")

    # Update baseline after recording detected changes.
    save_baseline(current_files)


if __name__ == "__main__":
    main()
