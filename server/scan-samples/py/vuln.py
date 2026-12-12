# Vulnerable sample: shell execution + unsafe deserialization.
import os
import pickle

os.system('ls ' + user_dir)
data = pickle.loads(blob)
