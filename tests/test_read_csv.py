#!/usr/bin/env python3
"""Quick test to read oracle/feature_data/html_data.csv"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
import csv

# Try reading with csv module directly
with open('oracle/feature_data/html_data.csv', 'r', encoding='utf-8') as f:
    reader = csv.reader(f)
    header = next(reader)
    print('Header:', header)
    for i, row in enumerate(reader):
        if i < 5:
            print(f'Row {i}: domain={row[0][:50]}..., html_path_len={len(row[1]) if len(row) > 1 else 0}')
        else:
            break