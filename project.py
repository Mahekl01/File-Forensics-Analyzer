import os
import sys
from pathlib import Path
import binascii
import textwrap
import hashlib
import requests
import json

VT_API = "5e538ddb364859aa8a7967d43fb3784b83a056e907ef8de8e6c040a35da60bf5"


magic_no = { 
	b"\x89\x50\x4E\x47": ("PNG Image", "Standard PNG image format"),
	b"\xEF\xBB\xBF": ("UTF-8 Text File", "UTF-8 encoded text file with BOM"),
	b"\xFF\xFE": ("UTF-16 LE Text File", "Little-endian UTF-16 encoded text file"),
	b"\xFE\xFF": ("UTF-16 BE Text File", "Big-endian UTF-16 encoded text file"),
	b"\xFF\xD8\xFF": ("JPEG Image", "Standard JPEG photo format"),
	b"\x47\x49\x46\x38": ("GIF Image", "GIF animation/image file"),
	b"\x42\x4D": ("BMP Image", "Bitmap image format"),
	b"\x49\x49\x2A\x00": ("TIFF Image", "TIFF (little endian) image"),
	b"\x4D\x4D\x00\x2A": ("TIFF Image", "TIFF (big endian) image"),
	b"\x52\x49\x46\x46": ("RIFF Container (WebP)", "WebP image inside RIFF container"),
	b"\x38\x42\x50\x53": ("PSD Image", "Adobe Photoshop image"),
	b"\x00\x00\x01\x00": ("ICO Icon", "Windows icon file"),
	b"\x25\x50\x44\x46": ("PDF Document", "Adobe PDF document"),
	b"\x50\x4B\x03\x04": ("ZIP-based Document", "DOCX/XLSX/PPTX/APK/JAR (ZIP container)"),
	b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1": ("MS Office Legacy", "Old DOC/XLS/PPT file"),
	b"\x7B\x5C\x72\x74\x66": ("RTF Document", "Rich Text Format document"),
	b"\x25\x21\x50\x53": ("PostScript", "PostScript document format"),
	b"\x3C\x3F\x78\x6D\x6C": ("XML/HTML File", "XML or HTML text file"),
	b"\xEF\xBB\xBF": ("UTF-8 Text BOM", "UTF-8 encoded text with BOM"),
	b"\xFF\xFE": ("UTF-16 LE Text", "Little-endian UTF-16 text"),
	b"\xFE\xFF": ("UTF-16 BE Text", "Big-endian UTF-16 text"),
	b"\x46\x4F\x52\x4D": ("IFF/FORM File", "IFF multimedia container"),
	b"\x1F\x8B": ("GZIP Archive", "GZIP compressed file"),
	b"\x42\x5A\x68": ("BZIP2 Archive", "BZIP2 compressed archive"),
	b"\x37\x7A\xBC\xAF\x27\x1C": ("7-Zip Archive", "7Z compressed file"),
	b"\x52\x61\x72\x21": ("RAR Archive v4", "RAR version 4 archive"),
	b"\x52\x61\x72\x21\x1A\x07\x01\x00": ("RAR Archive v5", "RAR version 5 archive"),
	b"\x75\x73\x74\x61\x72": ("TAR Archive", "USTAR tar archive"),
	b"\xFD\x37\x7A\x58\x5A\x00": ("XZ Archive", "XZ compressed file"),
	b"\x04\x22\x4D\x18": ("LZ4 Archive", "LZ4 high-speed compression"),
	b"\x50\x4B\x03\x04": ("ZIP Archive", "Base ZIP format"),
	b"\x4D\x5A": ("Windows EXE", "Windows Portable Executable program"),
	b"\x7F\x45\x4C\x46": ("ELF Executable", "Linux ELF binary/executable"),
	b"\xCA\xFE\xBA\xBE": ("Java Class", "Compiled Java .class file"),
	b"\x23\x21": ("Script (Shebang)", "Bash/Python/Perl script"),
	b"\x4C\x00\x00\x00": ("Windows LNK", "Windows shortcut file"),
	b"\xFE\xED\xFA\xCE": ("Mach-O 32-bit", "macOS 32-bit executable"),
	b"\xFE\xED\xFA\xCF": ("Mach-O 64-bit", "macOS 64-bit executable"),
	b"\x50\x4B\x03\x04": ("JAR File", "Java Archive (ZIP-based)"),
	b"\x49\x44\x33": ("MP3 Audio", "MP3 audio file with ID3 tags"),
	b"\xFF\xFB": ("MP3 Audio", "MP3 audio stream"),
	b"\x52\x49\x46\x46": ("RIFF Audio/Video", "WAV/AVI file in RIFF container"),
	b"\x00\x00\x00\x20\x66\x74\x79\x70": ("MP4 Video", "MPEG-4 video container"),
	b"\x1A\x45\xDF\xA3": ("MKV/WebM", "Matroska/WebM video container"),
	b"\x4F\x67\x67\x53": ("OGG Audio", "Ogg Vorbis audio file"),
	b"\x66\x4C\x61\x43": ("FLAC Audio", "Lossless FLAC audio file"),
	b"\x30\x26\xB2\x75\x8E\x66\xCF\x11": ("WMV/ASF Video", "Windows Media Video file"),
	b"\x53\x51\x4C\x69\x74\x65\x20\x66": ("SQLite Database", "SQLite relational database file"),
	b"\xD4\xC3\xB2\xA1": ("PCAP LE", "Packet capture file (little-endian)"),
	b"\xA1\xB2\xC3\xD4": ("PCAP BE", "Packet capture file (big-endian)"),
	b"\x0A\x0D\x0D\x0A": ("PCAP-NG", "Next-generation packet capture"),
	b"\x00\x01\x00\x00": ("TrueType Font", "TTF font file"),
	b"\x00\x00\x01\x00": ("ICO Icon", "Windows icon file"),
	b"\x23\x21": ("Shebang Script", "Bash/Python/Ruby shell script"),
	b"\x3C\x3F\x70\x68\x70": ("PHP Script", "PHP web script file"),
	b"\x2F\x2A": ("C/C++ Source", "C/C++ comment start (not strict magic number)"),
	b"\x7B\x0A": ("JSON File", "JSON data structure"),
	b"\x5B\x5B": ("Lua Script", "Lua script file"),
	b"\x23\x20": ("Shell Script", "Shell script or comment")
}
file_extensions = {
	".png": "PNG Image",
    	".jpg": "JPEG Image",
	".jpeg": "JPEG Image",
	".jpe": "JPEG Image",
    	".gif": "GIF Image",
    	".bmp": "BMP Image",
    	".tif": "TIFF Image",
    	".tiff": "TIFF Image",
    	".webp": "RIFF Container",
    	".psd": "PSD Image",
    	".ico": "ICO Icon",
	".pdf": "PDF Document",
	".docx": "ZIP-based Document",
	".xlsx": "ZIP-based Document",
	".pptx": "ZIP-based Document",
	".apk": "ZIP-based Document",
	".jar": "ZIP-based Document",
	".zip": "ZIP-based Document",
	".doc": "MS Office Legacy",
	".xls": "MS Office Legacy",
	".ppt": "MS Office Legacy",
	".rtf": "RTF Document",
	".ps": "PostScript",
	".html": "XML/HTML File",
	".htm": "XML/HTML File",
	".xml": "XML/HTML File",
	".txt": "UTF-8 Text BOM",
	".utf8": "UTF-8 Text BOM",
	".utf16": "UTF-16 LE Text",
	".iff": "IFF/FORM File",
	".aiff": "IFF/FORM File",
	".gz": "GZIP Archive",
	".bz2": "BZIP2 Archive",
	".7z": "7-Zip Archive",	
	".rar": "RAR Archive v4",
	".tar": "TAR Archive",
	".xz": "XZ Archive",
	".lz4": "LZ4 Archive",
	".exe": "Windows EXE",
	".dll": "Windows EXE",         
	".sys": "Windows EXE",
	".elf": "ELF Executable",
	".class": "Java Class",
	".sh": "Script (Shebang)",
	".py": "Script (Shebang)",
	".rb": "Script (Shebang)",
	".lnk": "Windows LNK",
	".dylib": "Mach-O 64-bit",
	".app": "Mach-O 64-bit",
	".jar": "JAR File",
        ".mp3": "MP3 Audio",
    	".wav": "RIFF Audio/Video",
    	".avi": "RIFF Audio/Video",
    	".mp4": "MP4 Video",
    	".m4v": "MP4 Video",
    	".mkv": "MKV/WebM",
    	".webm": "MKV/WebM",
    	".ogg": "OGG Audio",
    	".oga": "OGG Audio",
    	".flac": "FLAC Audio",
    	".wmv": "WMV/ASF Video",
    	".asf": "WMV/ASF Video",
	".sqlite": "SQLite Database",
    	".db": "SQLite Database",
    	".pcap": "PCAP LE",
    	".pcapng": "PCAP-NG",
    	".ttf": "TrueType Font",
    	".fon": "TrueType Font",
	".php": "PHP Script",
    	".c": "C/C++ Source",
    	".cpp": "C/C++ Source",
    	".json": "JSON File",
    	".lua": "Lua Script",
    	".bash": "Shell Script",
    	".zsh": "Shell Script",
    	".ksh": "Shell Script"
}

# -------------------------------------------------------
def file_size(file_name_path):
	fsize = os.path.getsize(file_name_path)
	if fsize <1024 * 1024:
		fsize_kb = fsize / 1024
		return f"{fsize_kb:.1f} KB"
	else:
		fsize_mb = fsize / (1024 * 1024)		
		return f"{fsize_mb:.1f} MB"
#--------------------------------------------------------
def file_hash(file_name_path):
	h = hashlib.sha256()
	with open(file_name_path, "rb")as f:
		for chunk in iter(lambda: f.read(4069),b""):
			h.update(chunk)
	return h.hexdigest()
#--------------------------------------------------------
def check_hash_vt(hash_value):
	url = f"https://www.virustotal.com/api/v3/files/{hash_value}"
	headers = {"x-apikey": VT_API}
	
	r = requests.get(url, headers=headers)
	if r.status_code == 200:
		data = r.json()
		stats = data["data"]["attributes"]["last_analysis_stats"]
		return {
			"malicious": stats["malicious"],
			"suspicious": stats["suspicious"],
			"undetected": stats["undetected"],
			"timeout": stats["timeout"]
        }
	elif r.status_code == 404:
		return "Hash not found in VirusTotal database"
	else:
		return f"Error: {r.status_code}"
# -------------------------------------------------------
def rd_magic_number(file_name_path, num_bytes=16):
	with open(file_name_path,"rb") as f:
		header = f.read(num_bytes)
	hex_string = header.hex()
	return header, hex_string 
#--------------------------------------------------------
def detect_file_type(raw_byte):
	for descrip, (file_type,desc) in magic_no.items():
		if raw_byte.startswith(descrip):
			return file_type, desc
	return "Unknown","no matching description found."
#---------------------------------------------------------
def get_ext_type(file_name_path):
	ext = Path(file_name_path).suffix.lower()
	ext_type = file_extensions.get(ext, "Unknown Extension Type") 
	return ext_type, ext
#--------------------------------------------------------
def compare_ty(ext_type, file_type):
	if ext_type == file_type:
		return "matches"
	else:
		return "suspicious"

#----------------------------------------------------------
def print_output(file_name, ext_type, ext_string, hex_magic, magic_type, status, fsize_str, description, h, scan_result):
	print("\n============================ File Analysis Report ===========================\n")
	print(f"File Name       : {file_name}")
	print(f"Extension Type  : {ext_type} ({ext_string})")
	print(f"Magic Number    : {hex_magic}")
	print(f"Actual file type: {magic_type}")
	print(f"Status          : {status}")
	print(f"File Size       : {fsize_str}")
	print(f"Description     : {description}")
	print(f"File hash(256)  : {h}")
	print(f"vtscan reuslts  : {scan_result}")
	print("\n==============================================================================\n")
#----------------------------------------------------------------
def main():
	if len(sys.argv) < 2:
		file_name_path = input("Enter file path: ").strip()
	else:
		file_name_path = sys.argv[1]
	if not os.path.isfile(file_name_path):
		print("Error: File does not exist.")
		sys.exit(1)
	fsize_str = file_size(file_name_path)
	raw_bytes, hex_magic = rd_magic_number(file_name_path)
	magic_type, description = detect_file_type(raw_bytes)
	ext_type, ext_str = get_ext_type(file_name_path)
	status = compare_ty(ext_type, magic_type)
	h = file_hash(file_name_path)
	scan_result = check_hash_vt(h)

	print_output(Path(file_name_path).name, ext_type, ext_str, hex_magic, magic_type, status, fsize_str, description, h, scan_result)
#-----------------------------------------------------------------
if __name__ == "__main__":
	main()

	 