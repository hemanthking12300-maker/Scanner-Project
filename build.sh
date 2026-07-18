#!/bin/bash
set -o errexit

# Install Nmap
apt-get update
apt-get install -y nmap

# Install Python dependencies
pip install --upgrade pip
pip install -r requirements.txt
