import os
import hashlib
import mimetypes
import magic
import yara

class FileScannerEngine:
    def __init__(self, yara_rules_path: str = None):
        self.yara_rules = None
        if yara_rules_path and os.path.exists(yara_rules_path):
            try:
                self.yara_rules = yara.compile(filepath=yara_rules_path)
            except Exception as e:
                print(f"YARA Error: {e}")

    def generate_sha256(self, file_path: str, progress_callback=None) -> str:
        sha256_hash = hashlib.sha256()
        file_size = os.path.getsize(file_path)
        bytes_read = 0
        chunk_size = 4194304  # 4MB streaming chunks

        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                sha256_hash.update(chunk)
                bytes_read += len(chunk)
                if progress_callback:
                    progress_callback(bytes_read / file_size)
                    
        return sha256_hash.hexdigest()

    def validate_mime(self, file_path: str) -> dict:
        _, ext = os.path.splitext(file_path)
        ms = magic.Magic(mime=True)
        real_mime = ms.from_file(file_path)
        expected_mime, _ = mimetypes.guess_type(file_path)

        mismatch = expected_mime is not None and real_mime != expected_mime
        return {
            "real_mime": real_mime,
            "extension": ext if ext else "None",
            "mismatch": mismatch
        }

    def run_yara(self, file_path: str) -> list:
        if not self.yara_rules:
            return []
        matches = self.yara_rules.match(file_path)
        return [str(match) for match in matches]