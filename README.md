# MalFusion

Finds signs of malware in Android and Windows files, and watches a Windows PC for suspicious connections.

| Folder | What it is |
|---|---|
| [malware_detection_platform/](malware_detection_platform/README.md) | The website: scans APK, EXE, DLL and SYS files with rules and machine learning. Live at https://malfusionguard.vercel.app |
| [guard/](guard/README.md) | MalFusion Guard, the Windows program. Download it from the website under `/download` |
| `train_apk.py`, `train_pe.py` | Train the APK and the EXE / DLL models |
| `build_geo_table.py`, `build_brand_certs.py` | Refresh the offline country table and the list of company certificates |

College project, non-commercial. Results are hints, not the verdict of an antivirus vendor.
