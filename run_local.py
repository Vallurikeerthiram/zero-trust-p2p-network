#!/usr/bin/env python3
"""
Zero-Trust P2P Network — Local Multi-Tab Swarm Launcher
Opens local browser tabs on 127.0.0.1 so Node 1, Node 2, Node 3... all run locally.
"""

import os
import sys

sys.path.append(os.path.abspath(os.path.dirname(__file__)))
from run_host import main

if __name__ == "__main__":
    main()
