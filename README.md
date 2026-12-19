# ICDFA-WADF202-Data-Carving-and-File-Recovery
Digital forensic investigation for ICDFA WADF202 Lab 3, demonstrating hexadecimal analysis, JPEG signature identification, binary file reconstruction, embedded file extraction, disk image examination and deleted file recovery using XXD, Binwalk, The Sleuth Kit and Scalpel.

# Lab 3 — Data Carving with XXD, Binwalk and Scalpel

**International Cybersecurity & Digital Forensics Academy (ICDFA)**  
**Student:** Sharon Omowumi  
**Course:** WADF202 — Computer and Digital Forensics  
**Cohort:** FCDF-COHORT-11 · L1/S2  
**Assessment:** Practical Laboratory 3  
**Submission date:** 18 December 2026  
**Status:** Theory and methodology complete; practical evidence and observed findings pending verification.

## Table of contents

- [Executive summary](#executive-summary)
- [1. Background and objectives](#1-background-and-objectives)
- [2. Evidence preservation and preparation](#2-evidence-preservation-and-preparation)
- [3. Part A — JPEG signatures and hexadecimal analysis](#3-part-a--jpeg-signatures-and-hexadecimal-analysis)
- [4. Part B — Metadata-like content](#4-part-b--metadata-like-content)
- [5. Part C — The Sleuth Kit](#5-part-c--the-sleuth-kit)
- [6. Part D — Binwalk](#6-part-d--binwalk)
- [7. Part E — USB image preparation](#7-part-e--usb-image-preparation)
- [8. Part F — Scalpel carving](#8-part-f--scalpel-carving)
- [9. Integrity verification and findings](#9-integrity-verification-and-findings)
- [10. Limitations](#10-limitations)
- [11. Conclusion](#11-conclusion)
- [12. Submission and demonstration](#12-submission-and-demonstration)
- [References](#references)

## Executive summary

This report presents a forensic methodology for examining authorised training evidence using hexadecimal analysis, metadata-based recovery, embedded signature discovery and file carving. The investigation is designed to preserve original evidence, identify JPEG markers, reconstruct binary content, examine disk structures and recover potentially inaccessible files. MD5 and SHA-256 provide integrity checks, while file identification and image decoding support validation of recovered artefacts. The expected outcomes are explained throughout; actual hashes, offsets, recovery counts and screenshots must be supplied from the practical execution before the investigation can be considered complete.

## 1. Background and objectives

Data carving is the recovery of file content from raw bytes using recognisable signatures and structural characteristics rather than relying exclusively on file-system metadata. Deletion may remove or invalidate directory entries and allocation records without immediately erasing the underlying bytes. Carving is therefore valuable when metadata is missing, damaged or unreliable. It cannot guarantee recovery where content is overwritten, fragmented, encrypted or otherwise inaccessible.

Metadata-based recovery uses surviving file-system records to locate content and may preserve filenames, timestamps and allocation information. Signature-based carving can recover content without those records, but often loses its original context. The two methods are complementary.

The objectives are to identify JPEG signatures, reconstruct a binary file from hexadecimal text, inspect metadata-like strings, examine partitions and data units with TSK, discover embedded structures with Binwalk, carve files using Scalpel and verify evidence integrity. All activities are restricted to authorised ICDFA training resources.

## 2. Evidence preservation and preparation

### 2.1 Module 7 review

The relevant concepts are file headers and footers, hexadecimal representation, metadata-based recovery, embedded file extraction, carving and cryptographic verification. Review the actual Module 7 material before executing the lab and record the completion time.

**Review status/date:** [INSERT ACTUAL REVIEW DETAILS]

<!-- Insert screenshots/01-module7-review.png -->
**Figure 1 — Module 7 review:** [INSERT SCREENSHOT]

### 2.2 Environment

Target platform: Kali Linux or Ubuntu forensic VM. Actual OS, tool versions and execution date: [INSERT]. Run the following in Bash. Commands are a reproducible procedure, not a claim that execution has occurred.

```bash
sudo apt update
sudo apt install xxd sleuthkit binwalk scalpel p7zip-full binutils file zip unzip
mkdir -p ~/ICDFA-Lab3/{evidence,working,hashes,logs,config,recovered,screenshots,report,submission}
cd ~/ICDFA-Lab3
set -o pipefail
cat /etc/os-release | tee logs/os.txt
uname -a | tee logs/kernel.txt
dpkg-query -W xxd sleuthkit binwalk scalpel p7zip-full binutils file | tee logs/tool_versions.txt
```

**Figure 2 — Environment and tools:** [INSERT SCREENSHOT]

### 2.3 Evidence inventory and initial hashes

Download the authorised files from ICDFA and place them in `evidence/`. The optional DOCX should only be included if supplied by the instructor.

| ID | Evidence | Size (bytes) | MD5 | SHA-256 |
|---|---|---|---|---|
| EV-001 | J_ub_law.jpg | Pending | Pending | Pending |
| EV-002 | Ch01InChap01.dd | Pending | Pending | Pending |
| EV-003 | 120M.7z | Pending | Pending | Pending |
| EV-004 | Extracted USB image (derived) | Pending | Pending | Pending |
| EV-005 | File_carving.docx (optional) | Pending availability | Pending | Pending |

```bash
ls -lh evidence/ | tee logs/evidence_listing.txt
stat -c '%n %s bytes' evidence/* | tee logs/evidence_sizes.txt
md5sum evidence/* | tee hashes/original_md5.txt
sha256sum evidence/* | tee hashes/original_sha256.txt
chmod a-w evidence/*
cp -p evidence/* working/
```

Hashing before analysis establishes a baseline. SHA-256 is the stronger integrity algorithm; MD5 is retained for compatibility with the assignment. Hashes demonstrate byte consistency, not provenance or authenticity by themselves. Original files remain separate from working copies; no image is mounted read-write.

**Figure 3 — Evidence inventory and initial hashes:** [INSERT SCREENSHOT]

### 2.4 Chain of custody

| Evidence | Activity | Custodian | Date/time and timezone |
|---|---|---|---|
| EV-001–003 | Download and preservation | Sharon Omowumi | [INSERT] |
| EV-004 | Archive extraction | Sharon Omowumi | [INSERT] |
| EV-005 | Optional acquisition, if available | Sharon Omowumi | [INSERT] |
| Recovered artefacts | Extraction, hashing and storage | Sharon Omowumi | [INSERT] |

## 3. Part A — JPEG signatures and hexadecimal analysis

JPEG uses `FF D8` as the Start of Image (SOI) marker and `FF D9` as the End of Image (EOI) marker. `FF E0` and `FF E1` are application segment markers commonly associated with JFIF and Exif respectively; neither is mandatory for every JPEG. A marker match alone does not establish that the entire file is valid. Trailing bytes may follow EOI.

```bash
xxd -g 1 -l 128 working/J_ub_law.jpg | tee logs/jpeg_header.txt
xxd -g 1 -s -128 working/J_ub_law.jpg | tee logs/jpeg_footer.txt
xxd -p working/J_ub_law.jpg > working/jpeg_hex_dump.txt
head working/jpeg_hex_dump.txt
xxd -r -p working/jpeg_hex_dump.txt recovered/reconstructed.jpg
file recovered/reconstructed.jpg | tee logs/reconstructed_type.txt
md5sum working/J_ub_law.jpg recovered/reconstructed.jpg | tee hashes/jpeg_md5_comparison.txt
sha256sum working/J_ub_law.jpg recovered/reconstructed.jpg | tee hashes/jpeg_sha256_comparison.txt
cmp working/J_ub_law.jpg recovered/reconstructed.jpg && echo 'Byte-for-byte identical' | tee logs/jpeg_comparison.txt
xdg-open recovered/reconstructed.jpg
```

`xxd -p` creates a plain hexadecimal representation; `xxd -r -p` converts it back to binary. This is reversible encoding, not compression or encryption.

| Test | Observed result |
|---|---|
| SOI marker and offset | [INSERT] |
| EOI marker and offset | [INSERT] |
| Original/reconstructed MD5 | [INSERT BOTH] |
| Original/reconstructed SHA-256 | [INSERT BOTH] |
| Byte comparison and image opening | [INSERT] |

**Expected conclusion:** A complete, unaltered hexadecimal dump should reconstruct the original byte sequence exactly. Matching hashes and a successful `cmp` confirm this; image opening additionally demonstrates usability.

**Figure 4 — JPEG header:** [INSERT SCREENSHOT]

**Figure 5 — JPEG footer:** [INSERT SCREENSHOT]

**Figure 6 — Reconstruction, image opening and hash comparison:** [INSERT SCREENSHOT(S)]

## 4. Part B — Metadata-like content

Printable strings may reveal camera identifiers, software, names, dates or format identifiers. They are investigative leads, not proof of authorship or creation time. Absence of a printable string does not prove that metadata is absent because metadata may be binary, encoded or otherwise inaccessible to `strings`.

```bash
xxd working/J_ub_law.jpg > logs/jpeg_full_hex.txt
strings -a -t x -n 4 working/J_ub_law.jpg | tee logs/jpeg_strings.txt
grep -Ei 'camera|canon|nikon|sony|kodak|adobe|photoshop|exif|jfif|software|date|copyright|author' logs/jpeg_strings.txt | tee logs/jpeg_metadata_search.txt
grep -E '[0-9]{4}[:/-][0-9]{2}[:/-][0-9]{2}' logs/jpeg_strings.txt | tee logs/jpeg_date_search.txt
```

Inspect the full strings and hexadecimal output, not only keyword matches. A grep exit status of 1 means no matching lines, not necessarily a tool failure.

| Item searched | Observed value and offset |
|---|---|
| Camera manufacturer/model | [INSERT OR NOT FOUND] |
| Software | [INSERT OR NOT FOUND] |
| Name/author | [INSERT OR NOT FOUND] |
| Date/time | [INSERT OR NOT FOUND] |
| Exif/JFIF | [INSERT OR NOT FOUND] |
| Other strings | [INSERT OR NOT FOUND] |

**Expected conclusion:** Only actually observed strings can be reported. Record `not found` for each unsuccessful search after examination; do not infer missing values.

**Figure 7 — Strings and metadata examination:** [INSERT SCREENSHOT]

## 5. Part C — The Sleuth Kit

A sector is an addressable storage unit. A file-system block or cluster is an allocation unit whose size depends on the file system. An inode or metadata address identifies a file-system record; FAT and NTFS use different metadata structures from Unix inodes. Partition offsets passed to TSK are measured in sectors, whereas `blkcat` addresses are file-system data units. They must not be treated as interchangeable.

```bash
DD=working/Ch01InChap01.dd
img_stat "$DD" | tee logs/dd_img_stat.txt
mmls "$DD" | tee logs/dd_mmls.txt
read -rp 'Confirmed partition start sector: ' DD_OFFSET
fsstat -o "$DD_OFFSET" "$DD" | tee logs/dd_fsstat.txt
fls -r -p -o "$DD_OFFSET" "$DD" | tee logs/dd_fls.txt
fls -r -d -p -o "$DD_OFFSET" "$DD" | tee logs/dd_deleted.txt
read -rp 'Actual metadata address from fls: ' INODE
istat -o "$DD_OFFSET" "$DD" "$INODE" | tee logs/dd_istat.txt
icat -o "$DD_OFFSET" "$DD" "$INODE" > recovered/inode_recovered.bin
file recovered/inode_recovered.bin | tee logs/inode_file_type.txt
read -rp 'Actual data-unit address from istat: ' BLOCK
blkcat -o "$DD_OFFSET" "$DD" "$BLOCK" 1 > recovered/data_unit.bin
xxd recovered/data_unit.bin | tee logs/dd_block_hex.txt
```

If `mmls` cannot identify a partition table, investigate whether the image contains a file system directly at offset zero using `fsstat`; document the actual error and confirmation. For a deleted entry, consider `icat -r` where supported and document the choice. Use the actual sector size; if a non-default size is required, apply the appropriate TSK `-b` option consistently.

| Parameter | Observed result |
|---|---|
| Image and sector size | [INSERT] |
| Partition start sector | [INSERT] |
| File-system type and data-unit size | [INSERT] |
| Selected filename and metadata address | [INSERT] |
| Selected data-unit address | [INSERT] |
| Extracted file type and content | [INSERT] |
| Deleted entries observed | [INSERT] |

**Expected conclusion:** TSK should reveal supported storage structures and permit metadata-based extraction or raw data-unit examination where the relevant records and bytes survive. Deleted entries do not guarantee intact recoverable content.

**Figure 8 — img_stat, mmls and fsstat:** [INSERT SCREENSHOT(S)]

**Figure 9 — fls and deleted entries:** [INSERT SCREENSHOT]

**Figure 10 — istat, icat and blkcat:** [INSERT SCREENSHOT(S)]

## 6. Part D — Binwalk

Binwalk scans binary content for known signatures and reports candidate structures and byte offsets. It is useful for discovering embedded archives, images and other content. Signature matches can be false positives and must be validated independently. A signature at offset zero may describe the outer file rather than an embedded object.

```bash
binwalk --help > logs/binwalk_help.txt
binwalk working/J_ub_law.jpg | tee logs/binwalk_jpeg.txt
binwalk working/Ch01InChap01.dd | tee logs/binwalk_dd.txt
```

If the optional DOCX is available, scan it as well. A DOCX is an Office Open XML ZIP package containing XML and potentially media files.

```bash
# Run only if the optional file exists.
binwalk working/File_carving.docx | tee logs/binwalk_docx.txt
```

For a validated embedded structure, manually extract from the correct source using the actual byte offset and a length established from the format structure or other reliable evidence:

```bash
read -rp 'Source file path: ' SOURCE
read -rp 'Confirmed byte offset: ' START
read -rp 'Confirmed byte length: ' LENGTH
dd if="$SOURCE" of=recovered/binwalk_manual.bin bs=1 skip="$START" count="$LENGTH" status=progress
file recovered/binwalk_manual.bin
sha256sum recovered/binwalk_manual.bin | tee hashes/binwalk_manual_sha256.txt
```

For automatic extraction, use the installed version's documented extraction option (commonly `-e`) in an isolated VM as an unprivileged user:

```bash
# Select the actual evidence file containing the candidate structure.
binwalk -e "$SOURCE" 2>&1 | tee logs/binwalk_extraction.txt
```

Record the generated extraction directory and copy validated outputs into `recovered/`. Do not execute extracted content. If no valid embedded structure or reliable length is found, document that limitation rather than inventing an extraction.

| Source | Offset (bytes) | Signature | Extraction/validation result |
|---|---|---|---|
| J_ub_law.jpg | [INSERT] | [INSERT] | [INSERT] |
| Ch01InChap01.dd | [INSERT] | [INSERT] | [INSERT] |
| File_carving.docx | [INSERT] | [INSERT] | [INSERT AVAILABILITY/RESULT] |

**Expected conclusion:** Binwalk can locate candidate embedded structures; successful extraction must be confirmed by file type, structural validity and hashes. If the optional DOCX is unavailable, the alternative supplied evidence satisfies the permitted practice route, subject to documenting actual results.

**Figure 11 — Binwalk scan:** [INSERT SCREENSHOT]

**Figure 12 — Extraction or documented limitation:** [INSERT SCREENSHOT]

## 7. Part E — USB image preparation

The archive and its extracted image are distinct evidence objects and must be hashed separately. Partition offsets must be obtained from the actual image. The guide's value of 128 is a hypothesis, not a verified finding. A partition starting byte offset is calculated as starting sector multiplied by sector size.

```bash
7z l working/120M.7z | tee logs/usb_archive_contents.txt
7z x working/120M.7z -oworking/usb | tee logs/usb_extraction.txt
find working/usb -type f -exec file {} \; | tee logs/usb_file_types.txt
read -rp 'Actual extracted USB image path: ' USB_IMAGE
stat -c '%n %s bytes' "$USB_IMAGE" | tee logs/usb_size.txt
md5sum "$USB_IMAGE" | tee hashes/usb_image_md5.txt
sha256sum "$USB_IMAGE" | tee hashes/usb_image_sha256.txt
chmod a-w "$USB_IMAGE"
img_stat "$USB_IMAGE" | tee logs/usb_img_stat.txt
mmls "$USB_IMAGE" | tee logs/usb_mmls.txt
read -rp 'Confirmed USB partition start sector: ' USB_OFFSET
fsstat -o "$USB_OFFSET" "$USB_IMAGE" | tee logs/usb_fsstat.txt
fls -r -p -o "$USB_OFFSET" "$USB_IMAGE" | tee logs/usb_fls.txt
fls -r -d -p -o "$USB_OFFSET" "$USB_IMAGE" | tee logs/usb_deleted.txt
```

| Parameter | Observed result |
|---|---|
| Extracted image name and size | [INSERT] |
| MD5 and SHA-256 | [INSERT] |
| Sector size | [INSERT] |
| Confirmed partition start sector | [INSERT] |
| Calculated partition start byte | [INSERT] |
| File-system type | [INSERT] |
| Deleted entries | [INSERT] |

**Expected conclusion:** Successful extraction and hashing establish a baseline for the derived USB image. The partition table and file-system analysis should determine the correct offset independently of the example value.

**Figure 13 — Archive extraction and image hashes:** [INSERT SCREENSHOT]

**Figure 14 — USB partition and file-system analysis:** [INSERT SCREENSHOT(S)]

## 8. Part F — Scalpel carving

Scalpel searches raw bytes for configured headers and footers and attempts to recover files within configured size limits. It can recover content from allocated or unallocated regions without intact metadata. Whole-image carving does not require the partition offset, but cannot independently establish that a recovered file was deleted.

```bash
cp /etc/scalpel/scalpel.conf config/scalpel.conf
nano config/scalpel.conf
```

Enable the appropriate JPEG/JPG rules in the installed configuration. An illustrative rule is shown below; verify compatibility and avoid redundant rules. The maximum size is an analyst-selected limit, not a property of all JPEG files.

```text
jpg y 20000000 \xff\xd8\xff \xff\xd9
```

```bash
grep -Ev '^[[:space:]]*(#|$)' config/scalpel.conf | tee logs/scalpel_active_config.txt
scalpel -c config/scalpel.conf -o recovered/scalpel_output "$USB_IMAGE" 2>&1 | tee logs/scalpel_execution.txt
find recovered/scalpel_output -type f | tee logs/scalpel_files.txt
find recovered/scalpel_output -type f -exec file {} \; | tee logs/scalpel_file_types.txt
cat recovered/scalpel_output/audit.txt | tee logs/scalpel_audit.txt
find recovered/scalpel_output -type f \( -iname '*.jpg' -o -iname '*.jpeg' \) | tee logs/scalpel_jpeg_list.txt
wc -l logs/scalpel_jpeg_list.txt
find recovered/scalpel_output -type f ! -name audit.txt -exec md5sum {} + | tee hashes/carved_md5.txt
find recovered/scalpel_output -type f ! -name audit.txt -exec sha256sum {} + | tee hashes/carved_sha256.txt
read -rp 'First actual recovered JPEG path: ' JPEG1
xdg-open "$JPEG1"
read -rp 'Second actual recovered JPEG path: ' JPEG2
xdg-open "$JPEG2"
```

Use a new or empty output directory for each run. Inspect `audit.txt` for recorded source offsets, sizes and carving outcomes. Validate the actual images visually and record any decoding errors. If fewer than two images are available, preserve the listing and error evidence instead of fabricating images.

| Artefact | Actual filename | Size | Source offset | MD5/SHA-256 record | Opens successfully? |
|---|---|---|---|---|---|
| REC-001 | [INSERT] | [INSERT] | [INSERT] | [INSERT] | [INSERT] |
| REC-002 | [INSERT] | [INSERT] | [INSERT] | [INSERT] | [INSERT] |

| Recovery metric | Observed result |
|---|---|
| Total carved artefacts (excluding audit log) | [INSERT] |
| JPEG candidates | [INSERT] |
| Successfully opened JPEGs | [INSERT] |
| Invalid/incomplete files | [INSERT] |
| Audit log availability | [INSERT] |

**Expected conclusion:** Where intact JPEG structures survive, Scalpel may recover readable images. Successful opening, file identification and hashes support validation, but do not prove original filenames, ownership or deletion status. Correlate carving offsets with file-system allocation evidence before asserting deletion.

**Figure 15 — Scalpel configuration:** [INSERT SCREENSHOT]

**Figure 16 — Scalpel execution:** [INSERT SCREENSHOT]

**Figure 17 — audit.txt and recovered file hashes:** [INSERT SCREENSHOT(S)]

**Figure 18 — First recovered JPEG:** [INSERT SCREENSHOT]

**Figure 19 — Second recovered JPEG or documented failure:** [INSERT SCREENSHOT]

## 9. Integrity verification and findings

```bash
cd ~/ICDFA-Lab3
md5sum -c hashes/original_md5.txt | tee logs/final_md5_verification.txt
sha256sum -c hashes/original_sha256.txt | tee logs/final_sha256_verification.txt
sha256sum -c hashes/usb_image_sha256.txt | tee logs/final_usb_verification.txt
find recovered -type f -exec md5sum {} + > hashes/all_recovered_md5.txt
find recovered -type f -exec sha256sum {} + > hashes/all_recovered_sha256.txt
```

**Figure 20 — Final integrity verification:** [INSERT SCREENSHOT]

| Finding | Expected outcome | Actual status |
|---|---|---|
| Original evidence integrity | Initial and final hashes match | Pending |
| JPEG signature analysis | SOI and EOI identified if present | Pending |
| Hex reconstruction | Identical binary content | Pending |
| Metadata examination | Observed strings or not found | Pending |
| TSK examination | Actual offsets and metadata/data-unit addresses | Pending |
| Binwalk | Validated candidates or documented absence | Pending |
| USB preparation | Extracted image hashed; offset confirmed | Pending |
| Scalpel | Carved artefacts and audit log, or documented failure | Pending |
| JPEG validation | Two readable images where available | Pending |

## 10. Limitations

- Fragmentation may cause a carver to combine unrelated bytes or produce incomplete files.
- Overwriting can permanently destroy recoverable content; encryption may prevent signature recognition.
- Missing metadata can prevent attribution of filenames, timestamps and deletion status.
- False-positive signatures and size limits can affect carving accuracy.
- Printable strings are not equivalent to verified structured metadata.
- Tool versions and unavailable resources may affect reproducibility.
- MD5 has known collision weaknesses; SHA-256 is preferred for stronger integrity assurance.

Actual errors and limitations: [INSERT COMMAND, ERROR MESSAGE, IMPACT AND CORRECTIVE ACTION; record none only if verified]. The optional DOCX availability and practical results have not yet been established in this draft.

## 11. Conclusion

The methodology demonstrates why data carving complements conventional file-system recovery. XXD provides direct binary inspection and reversible hexadecimal conversion; TSK enables examination of partition and file-system structures; Binwalk identifies candidate embedded content; and Scalpel supports signature-based recovery when metadata is unreliable. Cryptographic hashing and independent validation are essential to defensible forensic conclusions.

The expected outcome is preservation of original evidence, exact JPEG reconstruction and recovery of usable artefacts where sufficient data survives. Actual success cannot be asserted until the command outputs, hashes, screenshots and recovered files have been verified. Final observed conclusion: [INSERT VERIFIED OUTCOMES, RECOVERY COUNTS AND LIMITATIONS].

## 12. Submission and demonstration

### Repository layout

```text
README.md
report/ICDFA_Lab3_Sharon_Omowumi.pdf
submission/ICDFA_Lab3_Recovered_Evidence.zip
screenshots/
logs/
hashes/
config/scalpel.conf
recovered/
```

The PDF and ZIP are mandatory deliverables in addition to the GitHub link. This README is the repository report and does not replace them. Keep original images outside the repository. Use a private repository with examiner access unless redistribution is expressly authorised. Check logs and screenshots for sensitive information before sharing.

To insert screenshots, upload the PNG files under `screenshots/` and replace each placeholder with Markdown such as `![Figure 4 — JPEG header](screenshots/04-jpeg-header.png)`.

After completing the report and exporting it to PDF, create the evidence archive:

```bash
cd ~/ICDFA-Lab3
zip -r submission/ICDFA_Lab3_Recovered_Evidence.zip recovered hashes logs config screenshots
unzip -t submission/ICDFA_Lab3_Recovered_Evidence.zip
```

### Examiner evidence checklist

- [ ] Module 7 review proof
- [ ] Evidence inventory, sizes and initial hashes
- [ ] JPEG header and footer screenshots
- [ ] Reverse-hexdump reconstruction and matching hashes
- [ ] Metadata-like strings and actual findings
- [ ] TSK partition, metadata and data-unit outputs
- [ ] Binwalk scan and extraction or limitation
- [ ] USB archive extraction, hashes and confirmed offset
- [ ] Scalpel configuration, execution and audit.txt
- [ ] Recovered artefacts, file types and hashes
- [ ] Two opened JPEGs or documented failure
- [ ] Final integrity checks
- [ ] Completed PDF report and verified ZIP archive
- [ ] GitHub link with examiner access and practical demonstration

For the demonstration, explain the difference between metadata-based recovery and carving, show the original hash baseline, identify JPEG markers, demonstrate reconstruction, explain the actual TSK offset, show Scalpel configuration and audit output, and open the recovered images or explain the observed failure.

## References

1. ICDFA, WADF202 Module 7 — Data Carving and File Recovery Techniques; Lab 3 brief.
2. NIST SP 800-86, [Guide to Integrating Forensic Techniques into Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final).
3. [The Sleuth Kit documentation](https://www.sleuthkit.org/sleuthkit/docs.php).
4. [Binwalk project](https://github.com/ReFirmLabs/binwalk).
5. [Scalpel project](https://github.com/sleuthkit/scalpel).
6. [GNU Coreutils documentation](https://www.gnu.org/software/coreutils/manual/).
7. Installed Linux manual pages: `man xxd`, `man strings`, `man file`, `man md5sum`, `man sha256sum`.

---
**Prepared for ICDFA academic assessment — Sharon Omowumi.**
