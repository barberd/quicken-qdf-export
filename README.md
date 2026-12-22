# Quicken QDF Export / Convert

Export and convert the transactions from a **Quicken `.QDF` data file** into **QIF**, **OFX**, and **CSV**,
without needing Quicken installed. Works on Windows, macOS, and Linux.

If you find this utility useful, starring the repo helps other people find it.

It reads the Quicken file directly (decrypting it, including password-protected files), then writes a
folder of exportable files:

- `all_accounts.qif` — one combined QIF with every account
- `all_accounts.csv` — one combined CSV (spreadsheet) with every account
- `<account>.qif` — one QIF file per account
- `<account>.ofx` — one OFX file per account
- `<account>.csv` — one CSV (spreadsheet) file per account

You can import these into GnuCash, Moneydance, Microsoft Money, newer Quicken, Excel or any spreadsheet, or
anything else that reads QIF/OFX.

> This is an independent, unofficial tool. It is not affiliated with or endorsed by Quicken Inc.
> Quicken is a trademark of its owner. It only **reads** your file; it never changes it.

## Want to open your newer QDF in an older Quicken instead?

If you don't want to export your data and would rather open a newer `.QDF` file in an older
version of Quicken, there is a separate tool that rewrites the file's stored version stamp:
**https://github.com/barberd/quicken-qdf-downgrader**

---

## How to use

### 1. Install Python

If you don't already have Python 3, install it from the official site: **https://www.python.org/downloads/**

**Windows**
1. Go to https://www.python.org/downloads/ and click **Download Python** (3.x).
2. Run the installer. **On the first screen, check the box "Add python.exe to PATH"**, then click
   **Install Now**.
3. Finish the installer.

**macOS**
1. Go to https://www.python.org/downloads/ and download the macOS installer.
2. Open the downloaded `.pkg` and follow the prompts.

### 2. Download and extract this tool

1. Go to the **Releases** page: **https://github.com/barberd/quicken-qdf-export/releases**
2. Under the latest release, download the **`Source code (zip)`**.
3. **Extract/unzip it** (Windows: right-click → Extract All; macOS: double-click). You'll get a
   folder containing `qdf_export.py` and a couple of helper files.

### 3. Install the required packages

Open the extracted folder and run the installer for your system:

- **Windows:** double-click **`install-requirements.cmd`**
- **macOS / Linux:** run **`install-requirements.sh`** (in Terminal: `sh install-requirements.sh`)

This installs the two packages the tool needs (`pycryptodome` and `olefile`). You only do this once.

### 4. Run it

Give the tool your Quicken file.

**Windows** (Command Prompt / PowerShell, from inside the extracted folder):
```
python qdf_export.py "C:\path\to\My Quicken Data.QDF"
```

**macOS / Linux** (Terminal, from inside the extracted folder):
```
python3 qdf_export.py "/path/to/My Quicken Data.QDF"
```

Or, on **Windows**, just **drag your `.QDF` file and drop it onto `qdf_export.py`** in the folder.

If the file is password-protected, you'll be asked for the password.

The exported files are written into a new folder named after your file (for example
`My Quicken Data_export`) right next to the original.

**Options** (optional, after the file name):

- `--no-prompt`: never wait for keyboard input, so the tool can run from a script or scheduled
  job. The exit status is 0 on success and 1 on any error. A password-protected file is an error
  in this mode unless the password is supplied with `--password-file` or `QDF_PASSWORD` (below).
- `--password-file FILE`: for a password-protected file, read the password from the first line of
  `FILE` instead of asking. The environment variable `QDF_PASSWORD` does the same when no password
  file is given. There is no option that takes the password directly, because command-line
  arguments are visible to other users on the machine. If the supplied password is wrong, the tool
  asks for it as usual, or with `--no-prompt` exits with status 1. Both are ignored for files that
  have no password.
- `--qif-spec-splits`: write stock-split quantities as the plain ratio (see below).

---

## What gets exported

For each transaction: date, amount, payee, memo, check number, cleared status, and category (or the
other account, for transfers). Split transactions are exported with their individual lines.

`all_accounts.qif` starts with the file's tag list, category list (with descriptions, tax-related
flags and tax lines), account list (every account including investment accounts, with credit
limits and descriptions) and securities list (name, ticker and type), as Quicken's own QIF export does,
so importers can set these up before the transactions arrive. It ends with the price history of
every security that has a ticker symbol, one price per date. The per-account QIF files don't
repeat any of this. Category budgets and memorized transactions are not exported.

QIF and CSV include each transaction's address lines when it has them (the QIF `A` lines; one
`address` column in the CSV, with the lines joined by `; `). OFX has no field for them.

OFX files include a transaction ID (`FITID`) for each entry — the bank's own ID when the transaction
was originally downloaded from a bank, otherwise a stable ID derived from the Quicken record — so
re-importing into another program can avoid creating duplicates.

### Investment accounts: use the QIF or CSV file

Investment/brokerage accounts (stocks, funds, etc.) are exported to **QIF and CSV only** — there is
no `.ofx` file for them. OFX requires a registered security identifier (a CUSIP) for every security,
and Quicken's data file does not store one (it keeps only the security's name and ticker). Because
that identifier cannot be produced, a valid investment OFX file cannot be created. The QIF and CSV
exports identify securities by name and include the action, quantity, price, and amount, so **use the
`.qif` or `.csv` file for investment accounts.** (Bank, cash, credit-card, asset, and liability
accounts get `.qif`, `.ofx`, and `.csv`.)

Stock-split quantities are written the way Quicken does (the split ratio times ten, so a 5-for-4
split appears as `12.5`). To instead write the plain ratio as the QIF spec describes, pass
`--qif-spec-splits`.

## Supported files

Quicken for Windows `.QDF` files in the current (v6) format, as used by Quicken 2010 through the
Quicken Classic versions current at the time of publication. Both password-protected and
non-password files are supported.

If your file is from a version **older than Quicken 2010**, this tool cannot read it directly.
First open it in the free Quicken 2013 to convert it to the current format, then run this tool on
the converted file:
**https://www.quicken.com/support/how-and-when-use-intermediate-version-convert-older-versions-quicken**

For **Quicken 1998–2003** files, Quicken 2013 cannot open them either — use the free Quicken 2004
(from the same page above) to convert the file first, then open the result in Quicken 2013, and
finally run this tool.

## Troubleshooting

- **"Missing required package 'pycryptodome' / 'olefile'"** — run the installer from step 3 (`install-requirements.cmd` on Windows, `install-requirements.sh` on macOS/Linux).
- **"This does not look like a Quicken v6 QDF file"** — the file may be from a version older than
  Quicken 2010, or not a `.QDF` at all. For pre-2010 files, first convert the file using the free
  Quicken 2013 (link under **Supported files** above), then run this tool on the converted file.
- **Wrong password** — you get three tries; the password is the one you set in Quicken under
  *File → Set Password for this data file*.
- **0 transactions exported** — the file genuinely has no register transactions (for example a
  brand-new or template file).

## License

GPLv3 — see the [LICENSE](LICENSE) file. You are free to use, modify, and share this tool; if you
distribute a modified version, it must also be under the GPL and include its source.
