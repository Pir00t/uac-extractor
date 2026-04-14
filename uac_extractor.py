import argparse
import tarfile
from tarfile import FilterError
import gzip
import shutil
import os
import re
import fnmatch
import datetime
from pathlib import Path

VERSION = "1.0.0"

UAC_PATTERN = re.compile(r"^uac-[\w\-.]+-\d{14}\.tar\.gz$")

# -------------------------
# Profile definitions
# -------------------------
PROFILES = {
	"quick": {
		"no_check":    True,
		"skip_nested": True,   # skip nested .gz expansion
		"verbose":     False,
		"show_largest": False,
		"forensic_manifest": False,
	},
	"full": {
		"no_check":    False,
		"skip_nested": False,
		"verbose":     False,
		"show_largest": False,
		"forensic_manifest": False,
	},
	"forensic": {
		"no_check":    False,
		"skip_nested": False,
		"verbose":     True,
		"show_largest": True,
		"forensic_manifest": True,   # SHA-256 manifest of all extracted files
	},
}

def apply_profile(args):
	"""
	Merge profile defaults into args. Explicit CLI flags always win —
	a profile only sets a value when the user hasn't overridden it.
	"""
	if not args.profile:
		return

	profile = PROFILES.get(args.profile)
	if not profile:
		raise ValueError(f"Unknown profile '{args.profile}'. Choose from: {', '.join(PROFILES)}")

	# Only set if the flag is still at its argparse default (i.e. false / None)
	if profile["no_check"] and not args.no_check:
		args.no_check = True
	if profile["verbose"] and not args.verbose:
		args.verbose = True
	if profile["show_largest"] and not args.show_largest:
		args.show_largest = True

	# Profile-only flags that have no standalone CLI equivalent
	args.skip_nested = getattr(args, "skip_nested", False) or profile["skip_nested"]
	args.forensic_manifest = getattr(args, "forensic_manifest", False) or profile["forensic_manifest"]


class UACExtractor:
	def __init__(self, base_dir: Path, args):
		self.base_dir = base_dir.resolve()
		self.args = args
		self.log_file = self.base_dir / "uac_extract.log"
		self.reset_stats()

	# -------------------------
	# Stats
	# -------------------------
	def reset_stats(self):
		self.stats = {
			"symlinks":     0,
			"hardlinks":    0,
			"filtered":     0,
			"unsafe_links": 0,
			"extracted":    0,
			"corrupt_members": 0,
		}

	# -------------------------
	# Logging
	# -------------------------
	def log(self, message, archive_log=None, console=True):
		timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
		line = f"[{timestamp}] {message}"

		if console:
			print(line)

		with self.log_file.open("a") as f:
			f.write(line + "\n")

		if archive_log:
			with archive_log.open("a") as f:
				f.write(line + "\n")

	# -------------------------
	# Discovery
	# -------------------------
	def find_archives(self, pattern=None):
		files = [f for f in self.base_dir.glob("*.tar.gz") if UAC_PATTERN.match(f.name)]
		if pattern:
			files = [f for f in files if fnmatch.fnmatch(f.name, pattern)]
		return sorted(files)

	# -------------------------
	# Disk / Size helpers
	# -------------------------
	def estimate_tar_size(self, archive: Path):
		"""
		Opens the archive to sum member sizes. Returns (size, ok) — ok=False
		signals a corrupt or unreadable archive so the caller can warn early.
		"""
		try:
			with tarfile.open(archive, "r:gz") as tar:
				return sum(m.size for m in tar.getmembers()), True
		except (tarfile.TarError, EOFError, gzip.BadGzipFile, OSError) as e:
			self.log(f"⚠️  WARNING: archive may be corrupt or truncated ({archive.name}): {e}")
			return 0, False

	def get_free_space(self):
		return shutil.disk_usage(self.base_dir).free

	def human_size(self, size):
		for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
			if size < 1024:
				return f"{size:.2f} {unit}"
			size /= 1024
		return f"{size:.2f} PB"

	# -------------------------
	# Filtering
	# -------------------------
	def should_extract(self, name):
		"""
		Returns False if any path component matches an --exclude pattern.
		Matching is against individual components (directory names, filename),
		so --exclude memory_dump skips entries where 'memory_dump' is an actual
		path segment — not a substring anywhere in the full path string.
		Glob wildcards are supported: --exclude "*.bin" skips any .bin file.
		"""
		if not self.args.exclude:
			return True
		parts = Path(name).parts
		for pattern in self.args.exclude:
			if any(fnmatch.fnmatch(p, pattern) for p in parts):
				return False
		return True

	def is_unsafe_link(self, member):
		link = member.linkname
		return link.startswith("/") or ".." in Path(link).parts

	# -------------------------
	# Safe link handling
	# -------------------------
	def handle_symlink(self, member, dest, archive_log):
		self.stats["symlinks"] += 1
		if self.is_unsafe_link(member):
			self.stats["unsafe_links"] += 1

		meta_file = dest / (member.name + ".symlink")
		meta_file.parent.mkdir(parents=True, exist_ok=True)

		with open(meta_file, "w") as f:
			f.write(f"SYMLINK -> {member.linkname}\n")

		self.log(
			f"SYMLINK captured: {member.name} -> {member.linkname}",
			archive_log,
			console=self.args.verbose
		)

	def handle_hardlink(self, member, dest, archive_log):
		self.stats["hardlinks"] += 1

		meta_file = dest / (member.name + ".hardlink")
		meta_file.parent.mkdir(parents=True, exist_ok=True)

		with open(meta_file, "w") as f:
			f.write(f"HARDLINK -> {member.linkname}\n")

		self.log(
			f"HARDLINK captured: {member.name} -> {member.linkname}",
			archive_log,
			console=self.args.verbose
		)

	# -------------------------
	# Forensic manifest
	# -------------------------
	def write_manifest(self, dest: Path, archive_log):
		"""
		SHA-256 every extracted file and write a manifest alongside the
		extraction directory. Used by the 'forensic' profile.
		"""
		import hashlib

		manifest_path = dest.parent / (dest.name + ".manifest.sha256")
		self.log(f"Writing forensic manifest: {manifest_path.name}", archive_log)

		with manifest_path.open("w") as mf:
			mf.write(f"# UAC Extractor - SHA-256 manifest\n")
			mf.write(f"# Generated : {datetime.datetime.now().isoformat()}\n")
			mf.write(f"# Source dir: {dest}\n\n")

			for path in sorted(dest.rglob("*")):
				if not path.is_file():
					continue
				h = hashlib.sha256()
				try:
					with path.open("rb") as fh:
						for chunk in iter(lambda: fh.read(65536), b""):
							h.update(chunk)
					rel = path.relative_to(dest)
					mf.write(f"{h.hexdigest()}  {rel}\n")
				except OSError as e:
					mf.write(f"ERROR  {path.relative_to(dest)}  ({e})\n")

		self.log(f"Manifest written: {manifest_path.name}", archive_log)

	# -------------------------
	# Extraction
	# -------------------------
	def extract_tar(self, archive: Path, dest: Path, archive_log):
		"""
		Extract members one at a time. On corruption (truncated stream,
		bad CRC, unexpected EOF) we log a clear warning and continue with
		whatever members were successfully read before the error — honouring
		all active switches (exclude filters, dry-run, verbose, etc.).
		Returns True if extraction completed without corruption, False otherwise.
		"""
		st = archive.stat()
		corrupted = False

		try:
			with tarfile.open(archive, "r:gz") as tar:
				# getmembers() reads the entire index — if the archive is
				# truncated mid-index this will raise here and we fall through
				# to the outer except which handles it gracefully.
				try:
					members = tar.getmembers()
				except (tarfile.TarError, EOFError, gzip.BadGzipFile) as e:
					corrupted = True
					self.log(
						f"⚠️  CORRUPTION detected reading member list of {archive.name}: {e} "
						f"— will attempt partial extraction of members read so far.",
						archive_log
					)
					# tarfile may have partially populated its internal list
					members = tar.members  # whatever was read before the error

				total = len(members)

				for i, member in enumerate(members, 1):

					if not self.should_extract(member.name):
						continue

					if self.args.dry_run:
						if self.args.verbose:
							print(f"[DRY-RUN] {member.name}")
						continue

					try:
						tar.extract(member, path=dest, filter="data")
						self.stats["extracted"] += 1

					except FilterError as e:
						self.stats["filtered"] += 1
						self.log(
							f"FILTERED: {member.name} ({e})",
							archive_log,
							console=self.args.verbose
						)
						if member.issym():
							self.handle_symlink(member, dest, archive_log)
						elif member.islnk():
							self.handle_hardlink(member, dest, archive_log)
						continue

					except (tarfile.TarError, EOFError, zlib_error()) as e:
						# Mid-stream corruption on a specific member
						corrupted = True
						self.stats["corrupt_members"] += 1
						self.log(
							f"⚠️  CORRUPTION on member {member.name} ({e}) — skipping, continuing.",
							archive_log
						)
						continue

					# Restore timestamps
					target = dest / member.name
					try:
						os.utime(target, (member.mtime, member.mtime))
					except Exception:
						pass

					# Progress (lightweight)
					if not self.args.verbose and (i % 100 == 0 or i == total):
						print(f"[{i}/{total}] extracting...")

					if self.args.verbose:
						print(f"[{i}/{total}] {member.name}")

		except (tarfile.TarError, EOFError, gzip.BadGzipFile, OSError) as e:
			corrupted = True
			self.log(
				f"⚠️  FATAL read error on {archive.name}: {e} "
				f"— archive may be truncated. Extracted {self.stats['extracted']} member(s) before failure.",
				archive_log
			)

		finally:
			try:
				os.utime(archive, (st.st_atime, st.st_mtime))
			except Exception:
				pass

		if corrupted:
			self.log(
				f"⚠️  {archive.name} completed WITH CORRUPTION WARNINGS "
				f"({self.stats['corrupt_members']} bad member(s)). "
				f"Review {archive_log.name} for details.",
				archive_log
			)

		return not corrupted

	def extract_gz(self, gz_path: Path):
		output = gz_path.with_suffix('')
		st = gz_path.stat()

		try:
			with gzip.open(gz_path, 'rb') as f_in, open(output, 'wb') as f_out:
				shutil.copyfileobj(f_in, f_out)
				mtime = f_in.mtime

			if mtime:
				os.utime(output, (mtime, mtime))

			return output

		except Exception:
			return None

		finally:
			try:
				os.utime(gz_path, (st.st_atime, st.st_mtime))
			except Exception:
				pass

	# -------------------------
	# Processing
	# -------------------------
	def process(self, archives):
		skip_nested = getattr(self.args, "skip_nested", False)
		forensic    = getattr(self.args, "forensic_manifest", False)

		for archive in archives:
			self.reset_stats()

			archive_log = self.base_dir / (archive.stem.replace(".tar", "") + ".log")
			extract_dir = self.base_dir / archive.name.replace(".tar.gz", "")

			if extract_dir.exists() and any(extract_dir.iterdir()):
				if not self.args.overwrite:
					self.log(f"Skipping already extracted: {archive.name}")
					continue

			if not self.args.no_check:
				est, ok = self.estimate_tar_size(archive)
				free = self.get_free_space()
				status = "" if ok else " ⚠️  (integrity warning — see log)"
				print(f"{archive.name} → {self.human_size(est)} (free: {self.human_size(free)}){status}")

			if self.args.show_largest:
				print("Analyzing archive (this may take a moment)...")
				self.show_largest(archive)

			if self.args.dry_run:
				print(f"[DRY-RUN] Would extract: {archive.name}")
				continue

			extract_dir.mkdir(exist_ok=True)
			self.log(f"START {archive.name}", archive_log)

			clean = self.extract_tar(archive, extract_dir, archive_log)

			if not skip_nested:
				for gz in extract_dir.rglob("*.gz"):
					if gz.name.endswith(".tar.gz"):
						continue
					if not self.should_extract(gz.name):
						continue
					self.extract_gz(gz)

			if forensic and not self.args.dry_run:
				self.write_manifest(extract_dir, archive_log)

			self.log(f"DONE {archive.name}", archive_log)

			# Summary output
			print("\n--- Extraction Summary ---")
			if self.args.profile:
				print(f"Profile          : {self.args.profile}")
			print(f"Extracted entries: {self.stats['extracted']}")
			print(f"Filtered entries : {self.stats['filtered']}")
			print(f"Symlinks captured: {self.stats['symlinks']}")
			print(f"Hardlinks captured: {self.stats['hardlinks']}")
			print(f"Unsafe links blocked: {self.stats['unsafe_links']}")
			if self.stats["corrupt_members"] > 0:
				print(f"⚠️  Corrupt members skipped: {self.stats['corrupt_members']}")
			if not clean:
				print(f"⚠️  Archive had corruption — partial extraction. Check {archive_log.name}")
			if self.stats["unsafe_links"] > 0:
				print("⚠️  Unsafe links were detected and safely handled (see logs)")
			if forensic:
				print(f"📋 Forensic SHA-256 manifest written alongside extraction directory")
			print("--------------------------\n")

		print("✅ All processing complete.")

	# -------------------------
	# Preview
	# -------------------------
	def show_largest(self, archive: Path, top_n=10):
		try:
			with tarfile.open(archive, "r:gz") as tar:
				members = sorted(tar.getmembers(), key=lambda m: m.size, reverse=True)

			print("\nTop largest files:")
			for m in members[:top_n]:
				print(f"{self.human_size(m.size):>10}  {m.name}")
		except Exception:
			pass

	# -------------------------
	# Run
	# -------------------------
	def run(self):
		archives = self.find_archives(self.args.pattern)

		if not archives:
			print("No matching UAC archives found in the specified directory.")
			print("Tip: run with -h/--help for usage or ensure you're in the correct directory.")
			return

		if not (self.args.all or self.args.pattern):
			print(f"Found {len(archives)} archives:")
			for i, f in enumerate(archives, 1):
				print(f"{i}. {f.name}")

			choice = input("\n1) All\n2) Filter\nChoose: ")
			if choice == "2":
				pattern = input("Enter wildcard: ")
				archives = self.find_archives(pattern)

		if not archives:
			print("No files selected.")
			return

		if self.args.yes or input("Proceed? (y/n): ").lower() == "y":
			self.process(archives)
		else:
			print("Cancelled.")


# -------------------------
# zlib error helper
# -------------------------
def zlib_error():
	"""Return zlib.error for use in except tuples without a top-level import."""
	import zlib
	return zlib.error


# -------------------------
# CLI
# -------------------------
def parse_args():
	parser = argparse.ArgumentParser(
		description=f"UAC Extractor v{VERSION}",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
profiles:
  quick     Fast triage — skips disk check and nested .gz expansion.
  full      Default behaviour (same as no --profile).
  forensic  Verbose + show-largest + SHA-256 manifest of all extracted files.

Individual flags always override profile defaults.
""",
	)

	parser.add_argument("-d", "--dir", default=".")
	parser.add_argument("-a", "--all", action="store_true")
	parser.add_argument("-p", "--pattern")
	parser.add_argument("-y", "--yes", action="store_true")
	parser.add_argument("--overwrite", action="store_true")
	parser.add_argument("--dry-run", action="store_true")
	parser.add_argument("-v", "--verbose", action="store_true")

	parser.add_argument("--exclude", action="append")
	parser.add_argument("--show-largest", action="store_true")
	parser.add_argument("--no-check", action="store_true")

	parser.add_argument(
		"--profile",
		choices=["quick", "full", "forensic"],
		default=None,
		metavar="PROFILE",
		help="Preset mode: quick | full | forensic (see below)",
	)

	return parser.parse_args()


def main():
	args = parse_args()

	# Initialise profile-only flags so script can always read them safely
	args.skip_nested = False
	args.forensic_manifest = False

	try:
		apply_profile(args)
	except ValueError as e:
		print(f"Error: {e}")
		return

	base_dir = Path(args.dir)

	if not base_dir.is_dir():
		print(f"Invalid directory: {base_dir}")
		return

	extractor = UACExtractor(base_dir, args)
	extractor.run()


if __name__ == "__main__":
	main()