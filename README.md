# Agent-Zero-unauthorized-directory-creation
Agent Zero v2 FileBrowser API: POST /api/rename_work_dir_file lacks authentication and path confinement; create_folder only startswith(drive root) then os.makedirs, allowing arbitrary directory creation including Windows Startup folder (CWE-306/CWE-22). PoC: exp_v6_mkdir.py. CVSS 3.1 6.4 Medium. CVE audit &amp; reproduction by taalsa.
