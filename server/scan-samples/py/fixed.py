# Corrected sample: argument list without a shell + data-only format.
import json
import subprocess

subprocess.run(['ls', user_dir], shell=False)
data = json.loads(blob)
