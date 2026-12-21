---
title: "Install the bengal-zoomies package with pip or uv"
description: "Install Zoomies in a Python environment and check which package name to install and which module to import."
weight: 10
nav_title: "Installation"
---

## Requirements

- Python 3.14+ (free-threaded 3.14t recommended)
- `cryptography` >= 42.0.0 (installed automatically)

## Install

::::{tabs}

:::{tab} uv
```bash
uv add bengal-zoomies
```
:::

:::{tab} pip
```bash
pip install bengal-zoomies
```
:::

:::{tab} From source
```bash
git clone https://github.com/lbliii/zoomies.git
cd zoomies
uv sync --group dev
```
:::

::::

## Verify

```python
import zoomies

print(zoomies.__version__)
```
