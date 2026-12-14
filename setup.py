#!/usr/bin/env python3
"""
Setup script for gr-linux-crypto module.
"""

from setuptools import setup, find_packages
import os

# Read the README file
with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

# Read requirements
with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="gr-linux-crypto",
    version="1.0.0",
    author="GNU Radio Linux Crypto Team",
    description="GNU Radio module for Linux kernel crypto infrastructure integration",
    long_description=long_description,
    long_description_content_type="text/markdown",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: Science/Research",
        "License :: OSI Approved :: GNU General Public License v3 (GPLv3)",
        "Operating System :: POSIX :: Linux",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: C++",
        "Topic :: Communications",
        "Topic :: Security :: Cryptography",
        "Topic :: Software Development :: Libraries :: Python Modules",
    ],
    python_requires=">=3.10",
    install_requires=requirements,
    extras_require={
        "dev": [
            "pytest>=8.0",
            "pytest-cov>=5.0",
            "black>=24.0",
            "flake8>=7.0",
            "mypy>=1.8",
        ],
        "optional": [
            "blake3>=1.0",
            "pyzmq>=26.0",
            "qrcode[pil]>=8.0",
            "lxml>=5.0",
            "scapy>=2.5",
        ],
    },
    entry_points={
        "console_scripts": [
            "gr-linux-crypto-test=gr_linux_crypto.test:main",
        ],
    },
    include_package_data=True,
    package_data={
        "gr_linux_crypto": [
            "grc/*.yml",
            "examples/*.py",
        ],
    },
    zip_safe=False,
)

