#!/usr/bin/env python3
#
# qdf_export.py -- export Quicken QDF transactions to QIF and OFX.
# Copyright (C) 2026  Don Barber
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License as published by the Free Software
# Foundation, either version 3 of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
# PARTICULAR PURPOSE.  See the GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License along with
# this program.  If not, see <https://www.gnu.org/licenses/>.
#
"""
qdf_export.py -- read a Quicken QDF data file and export its transactions to QIF and OFX.

Drop a .QDF file onto this script (Windows), or run:  python qdf_export.py "My Data.QDF"
Options:  --no-prompt (never wait for input; exit status 0 = ok, 1 = error)
          --qif-spec-splits (write stock-split ratios as the plain ratio)
          --password-file FILE (read the password from FILE's first line; or set QDF_PASSWORD)

It decrypts the file (no Quicken needed), reads the accounts and transactions, and writes a
folder next to the input file containing:
    all_accounts.qif      combined QIF: tag, category and security lists, every account, prices
    all_accounts.csv      combined CSV (spreadsheet) with every account
    <account>.qif         one QIF per account
    <account>.ofx         one OFX per account (except investment accounts)
    <account>.csv         one CSV per account

If the file is password-protected, you'll be prompted for the password (or it is read from
--password-file / the QDF_PASSWORD environment variable).

Requires Python 3 and two small packages:  pip install pycryptodome olefile
See README for step-by-step install instructions.
"""

import struct, sys, os, collections, datetime, csv

# --no-prompt: never wait for keyboard input (for scripts); errors exit with a non-zero status.
NO_PROMPT = "--no-prompt" in sys.argv[1:]


def _pause(msg="Press Enter to close..."):
    if not NO_PROMPT:
        input(msg)


try:
    from Crypto.Cipher import ARC2, AES
except ImportError:
    try:
        from Cryptodome.Cipher import ARC2, AES
    except ImportError:
        print("\nMissing required package 'pycryptodome'.")
        print("Install it with:  pip install pycryptodome olefile\n")
        _pause()
        sys.exit(1)

import hashlib

PS = 0x1010


# =====================================================================================
#  Decryption  (standalone; no Quicken / no DLL needed)
# =====================================================================================
_DEFAULT_PRIMITIVE = bytes.fromhex("9bb8a0dade82e25eac5ffb148eab7f4c9fbd4c30")   # no-password files


def _password_primitive(password):
    h = bytearray(hashlib.sha1(password.encode("latin1")).digest())
    h[0:10] = b"\x00" * 10
    h = bytes(h)
    for _ in range(1272):
        h = hashlib.sha1(h).digest()
    return h


def _data_key(blob40, primitive):
    x = primitive[8:20] + primitive[0:8]
    for _ in range(1000):
        x = hashlib.md5(x).digest()
    pk = ARC2.new(x[:8], ARC2.MODE_CBC, x[8:16], effective_keylen=80).decrypt(blob40)
    if pk[32:] != bytes([8]) * 8:
        return None            # wrong password / not this scheme
    return pk[:32]


def _mixed_key(pk, material):
    mk = bytearray(pk)
    for i in range(32):
        mk[i] ^= i
    for j in range(8):
        mk[j]      ^= material[j]
        mk[j + 8]  ^= (material[j] + 1) & 0xFF
        mk[j + 16] ^= (material[j] + 2) & 0xFF
        mk[j + 24] ^= (material[j] + 3) & 0xFF
    return bytes(mk)


def _descramble(page):
    p = bytearray(page)
    for o in (14, 12, 10, 8, 6, 4, 2, 0):
        j = struct.unpack_from("<I", p, o)[0] % 0xFDF
        p[0x30 + j] ^= p[0x31 + j]
    return bytes(p)


def _read_qdf_stream(path):
    d = open(path, "rb").read()
    if d[:4] == bytes.fromhex("ac9ebd8f"):
        return d
    # OLE/CFB container -> pull the .QDF stream
    try:
        import olefile
    except ImportError:
        raise SystemExit("Missing required package 'olefile'.  Install:  pip install olefile")
    return olefile.OleFileIO(path).openstream(".QDF").read()


def read_qph_stream(path):
    """The .QPH (price history) stream of a data file, or None if there is none."""
    try:
        import olefile
        ole = olefile.OleFileIO(path)
        return ole.openstream(".QPH").read() if ole.exists(".QPH") else None
    except Exception:
        return None


def decrypt_qdf(path, password=None):
    d = _read_qdf_stream(path)
    if d[:4] != bytes.fromhex("ac9ebd8f") or d[4:8] != bytes.fromhex("00000600"):
        raise SystemExit("This does not look like a Quicken v6 QDF file.")
    primitive = _password_primitive(password) if password else _DEFAULT_PRIMITIVE
    pk = _data_key(d[0x108:0x108 + 40], primitive)
    if pk is None:
        return None
    out = bytearray()
    for n in range(len(d) // PS):
        page = d[n * PS:(n + 1) * PS]
        if n == 0:
            material = page[0x260:0x280]
            body = AES.new(_mixed_key(pk, material), AES.MODE_CBC, material[:16]).decrypt(page[0x280:0x280 + 0xD90])
            out += page[:0x280] + body
        else:
            p = _descramble(page)
            material = p[0:0x20]
            body = AES.new(_mixed_key(pk, material), AES.MODE_CBC, material[:16]).decrypt(p[0x20:0x20 + 0xFF0])
            out += material + body
    return bytes(out)


# =====================================================================================
#  Parser  (decrypted paged B-tree store)
# =====================================================================================
class QDF:
    def __init__(self, data):
        self.d = data
        self.npg = len(data) // PS
        self.entries = []
        self.records = collections.defaultdict(dict)
        self._index()
        self._load()
        self.strings = {}
        self.accts = {}
        self._tables()

    def pg(self, n):
        return self.d[n * PS:(n + 1) * PS]

    def _index(self):
        for n in range(self.npg):
            p = self.pg(n)
            if n == 0 or struct.unpack_from("<H", p, 0x24)[0] != 8:
                continue
            esize = struct.unpack_from("<I", p, 0x30)[0]
            if esize not in (12, 14):
                continue
            cnt = struct.unpack_from("<H", p, 0x34)[0]
            if cnt > (PS - 0x36) // esize:
                continue
            for k in range(cnt):
                fp, ln, lid = struct.unpack_from("<III", p, 0x36 + k * esize)
                if fp:
                    self.entries.append((fp, ln, lid))

    def _readrec(self, fp, total):
        out = bytearray(); rt = None; seen = set(); v = fp
        while v:
            page = v & 0xFFFFF; off = 0x30 + (v >> 20)
            if page >= self.npg or (page, off) in seen:
                break
            seen.add((page, off)); p = self.pg(page)
            kind = struct.unpack_from("<H", p, off)[0]
            size = struct.unpack_from("<H", p, off + 2)[0]
            nxt = struct.unpack_from("<I", p, off + 4)[0]
            if rt is None:
                rt = kind & 0x7FFF
            out += p[off + 8:off + 8 + size]; v = nxt
            if len(out) >= total:
                break
        return rt, bytes(out[:total])

    def _load(self):
        self.all_records = []   # lossless (rt, lid, payload); records[] dict is lossy on collisions
        for fp, ln, lid in self.entries:
            rt, pl = self._readrec(fp, ln)
            if rt is not None:
                self.records[rt][lid] = pl
                self.all_records.append((rt, lid, pl))

    def _tables(self):
        for lid, pl in self.records.get(0x00, {}).items():
            if len(pl) >= 10:
                self.strings[struct.unpack_from("<I", pl, 0)[0]] = pl[10:].split(b"\0")[0].decode("cp1252", "replace")
        for lid, pl in self.records.get(0x80, {}).items():
            if len(pl) >= 261:
                self.accts[struct.unpack_from("<I", pl, 0)[0]] = (pl[4], pl[5:261].split(b"\0")[0].decode("cp1252", "replace"))


# =====================================================================================
#  Export  (QIF + OFX)
# =====================================================================================
KIND_QIF = {0: "Cat", 1: "Cat", 3: "Bank", 4: "CCard", 5: "Cash", 6: "Oth A", 7: "Oth L"}
KIND_OFX = {3: ("CHECKING", False), 4: ("CREDITCARD", True), 5: ("CHECKING", False),
            6: ("SAVINGS", False), 7: ("CREDITCARD", True)}
ACCOUNT_KINDS = {3, 4, 5, 6, 7}


def _sq(q, ref):
    """String for a QIF line: Quicken strips trailing whitespace from every QIF field."""
    return _s(q, ref).rstrip()


def _s(q, ref):
    return q.strings.get(ref, "") if ref else ""


def _register_order(t):
    """Sort key for an (lid, record) pair, in Quicken's register order: date, then the signed
    sort key at +0x0A (deposit 333 before payment 666, Opening Balance 0, StkSplit -1), then
    the register reference."""
    p = t[1]
    return (struct.unpack_from("<H", p, 0x08)[0], p[0x07], p[0x06],
            struct.unpack_from("<i", p, 0x0A)[0], struct.unpack_from("<I", p, 0)[0])


def _collect(q):
    # Gather split lines across all 0x0b3 fragments for a register reference. A split with more
    # than 10 lines spans several records that share the register ref and differ by sequence
    # number (+4); the lossy records[] dict keeps only one, so use the lossless all_records list.
    frags = collections.defaultdict(list)
    for rt, lid, p in getattr(q, "all_records", []):
        if rt != 0x0B3 or len(p) < 8:
            continue
        parent = struct.unpack_from("<I", p, 0)[0]
        seq = struct.unpack_from("<H", p, 4)[0]
        frags[parent].append((seq, p))
    splits = collections.defaultdict(list)
    for parent, parts in frags.items():
        for seq, p in sorted(parts):
            count = struct.unpack_from("<H", p, 6)[0]
            for i in range(count):
                b = 8 + 77 * i
                if b + 20 > len(p):
                    break
                splits[parent].append((struct.unpack_from("<I", p, b)[0],
                                       struct.unpack_from("<I", p, b + 8)[0],
                                       struct.unpack_from("<q", p, b + 12)[0]))
    by_acct = collections.defaultdict(list)
    for lid, p in q.records.get(0xF7, {}).items():
        if len(p) < 0x6B:
            continue
        by_acct[struct.unpack_from("<H", p, 0x04)[0]].append((lid, p))
    return splits, by_acct


def _fitid_map(q):
    m = {}
    for rt in (0x086, 0x13C):
        for lid, p in q.records.get(rt, {}).items():
            if len(p) <= 0x81:
                continue
            ref = struct.unpack_from("<I", p, 0)[0]
            fit = p[0x81:].split(b"\0")[0].decode("latin1", "replace").strip()
            if fit:
                m.setdefault(ref, fit)
    return m


# --- investment accounts (kind 8) ---
# QDF investment action codes -> (QIF action, OFX action kind). OFX kind: BUY/SELL/INCOME/REINV/
# XFER (share transfer) / BANK (cash in/out of the investment account).
_INV_ACTIONS = {
    0x00: ("Cash", "BANK"),
    0x01: ("Buy", "BUY"),       0x02: ("BuyX", "BUY"),
    0x03: ("CGLong", "INCOME"), 0x05: ("CGShort", "INCOME"),
    0x07: ("Div", "INCOME"),    0x09: ("IntInc", "INCOME"),
    0x08: ("DivX", "INCOME"),
    0x0C: ("ReinvDiv", "REINV"),0x0D: ("ReinvLg", "REINV"), 0x0E: ("ReinvSh", "REINV"),
    0x10: ("RtrnCap", "INCOME"),
    0x11: ("Sell", "SELL"),     0x12: ("SellX", "SELL"),
    0x13: ("ShrsIn", "XFER"),   0x14: ("ShrsOut", "XFER"),
    0x15: ("StkSplit", "SPLIT"),
    0x16: ("XIn", "BANK"),      0x17: ("XOut", "BANK"),
    0x19: ("ReinvInt", "REINV"),0x1B: ("IntIncX", "INCOME"),
    0x22: ("Grant", "OTHER"),   0x23: ("Vest", "OTHER"),   0x24: ("Exercise", "OTHER"),
    0x27: ("ShtSell", "SELL"),  0x29: ("CvrShrt", "SELL"),
    0x2C: ("ContribX", "BANK"), 0x2D: ("WithdrwX", "BANK"),
}

# StkSplit quantity: Quicken writes the split ratio times ten (a 5-for-4 split = 1.25 -> 12.5).
# True = match Quicken (default); False = write the plain ratio, as the QIF spec describes.
SPLIT_RATIO_X10 = True

# Investment actions whose QIF "T" amount comes from +0x93 (the trade/proceeds field) rather
# than +0x24 (the register amount / carried basis). For these, +0x24 can hold a partial basis
# while +0x93 is the actual cash value. T is always written as a positive number and omitted
# when zero.
_INV_AMT_0X93 = {0x02, 0x11, 0x12, 0x27, 0x29}


def _securities(q):
    """0x0f2 security id -> (name, ticker)."""
    out = {}
    for lid, p in q.records.get(0xF2, {}).items():
        name = p[4:].split(b"\0")[0].decode("cp1252", "replace") if len(p) > 4 else ""
        ticker = p[0x91:].split(b"\0")[0].decode("cp1252", "replace") if len(p) > 0x91 else ""
        out[lid] = (name, ticker)
    return out


def _price_map(q):
    """0x0f8 companion: price-per-share (share64) at +184, keyed by parent txn ref."""
    out = {}
    for lid, p in q.records.get(0xF8, {}).items():
        if len(p) >= 184 + 8:
            out[lid] = _share64(struct.unpack_from("<q", p, 184)[0])
    return out


def _share64(x):
    """Decode the share64 quantity encoding (bit63 set; frac bits62-32 /1e8; whole bits30-0;
    bit31 sign). Returns a float, or None if not a valid share64 value."""
    if not (x >> 63) & 1:
        return None
    whole = x & 0x7FFFFFFF
    frac = (x >> 32) & 0x7FFFFFFF
    v = whole + frac / 1e8
    return -v if (x >> 31) & 1 else v


def _tf_inv(p):
    """Investment-specific 0xF7 fields."""
    return dict(secref=struct.unpack_from("<I", p, 0x85)[0] if len(p) >= 0x89 else 0,
                shares=_share64(struct.unpack_from("<q", p, 0x89)[0]) if len(p) >= 0x91 else None,
                action=struct.unpack_from("<H", p, 0x91)[0] if len(p) >= 0x93 else 0)


def _inv_txn_amount(p, action):
    """QIF "T" amount in cents for an investment row, always positive and omitted when zero.
    _INV_AMT_0X93 actions take +0x93 (trade/proceeds); the rest take the register amount +0x24,
    falling back to +0x93 when +0x24 is zero (e.g. DivX)."""
    a24 = struct.unpack_from("<q", p, 0x24)[0] if len(p) >= 0x2C else 0
    a93 = struct.unpack_from("<q", p, 0x93)[0] if len(p) >= 0x9B else 0
    v = a93 if action in _INV_AMT_0X93 else (a24 if a24 != 0 else a93)
    return abs(v)


def _inv_commission(p):
    """Commission/fee in cents at +0xAB, or 0."""
    return struct.unpack_from("<q", p, 0xAB)[0] if len(p) >= 0xB3 else 0


# Negative codes in the numeric Num field map to these QIF/register labels.
_NUM_CODES = {-1: "Print", -4: "FIXED", -5: "Send", -6: "DEP",
              -7: "TXFR", -8: "ATM", -9: "EFT", -11: "Online Xfr"}


def _num_field(p):
    """Decode the 13-byte Num union at +0x2C into (text, check_number).
    If the u32 at +0x2C is non-zero the field is NUL-terminated text (e.g. 'Sched', 'INTERAC',
    'DEP'); otherwise the i32 at +0x30 is a check number (positive) or a negative code."""
    if len(p) < 0x39:
        return "", 0
    if struct.unpack_from("<I", p, 0x2C)[0] != 0:
        text = p[0x2C:0x39].split(b"\0")[0].decode("cp1252", "replace").strip()
        return text, 0
    n = struct.unpack_from("<i", p, 0x30)[0]
    if n > 0:
        return str(n), n
    if n < 0:
        return _NUM_CODES.get(n, ""), 0
    return "", 0


def _tf(p):
    num_text, check_number = _num_field(p)
    return dict(day=p[0x06], month=p[0x07], year=p[0x08] + 1900,
                amount=struct.unpack_from("<q", p, 0x24)[0],
                num=num_text,              # QIF "N" value: check number or code/text
                checknum=check_number,     # numeric check number only (for OFX), else 0
                catref=struct.unpack_from("<I", p, 0x4E)[0],
                flags=struct.unpack_from("<I", p, 0x5F)[0],
                payee_ref=struct.unpack_from("<I", p, 0x63)[0],
                memo_ref=struct.unpack_from("<I", p, 0x67)[0])


def _safe(name):
    keep = "".join(c if (c.isalnum() or c in " -_") else "_" for c in name).strip()
    return (keep or "account").replace(" ", "_")


def _address_lines(q, lid):
    """Five address lines for a register row, from its 0x0f8 companion body.
    The body holds string IDs at +0x14, +0x18, +0x1C, +0x20, +0x24 (0 / 0xFFFFFFFF = empty).
    Stored per transaction, not per payee."""
    p = q.records.get(0xF8, {}).get(lid)
    out = []
    for o in range(0x14, 0x28, 4):
        v = struct.unpack_from("<I", p, o)[0] if p and len(p) >= o + 4 else 0
        out.append(_sq(q, v) if v != 0xFFFFFFFF else "")
    return [a.replace("\r", " ").replace("\n", " ") for a in out]


def _qif_catline(q, catref):
    ent = q.accts.get(catref)
    if not ent:
        return None
    kind, name = ent
    if kind in (0, 1):            # income / expense category
        return None if name.startswith("_") else name   # names starting "_" are internal
    return f"[{name}]"            # any real account (bank, card, asset, liability, investment)


def _qif_block(out, q, aid, splits, by_acct, secs=None):
    kind, name = q.accts[aid]
    if kind == 8:
        _qif_invest_block(out, q, aid, by_acct, secs or _securities(q), _price_map(q))
        return
    qtype = KIND_QIF.get(kind, "Bank")
    if qtype == "Cat":
        qtype = "Bank"
    out.write(f"!Account\nN{name}\nT{qtype}\n^\n!Type:{qtype}\n")
    for lid, p in sorted(by_acct[aid], key=_register_order):
        f = _tf(p)
        out.write(f"D{f['month']:d}/{f['day']:d}/{f['year']:d}\n")
        out.write(f"T{f['amount']/100:.2f}\n")
        if f["num"]:
            out.write(f"N{f['num']}\n")
        if f["flags"] & 0x1C:
            out.write("CX\n" if (f["flags"] >> 0x17) & 1 else "C*\n")
        pay = _sq(q, f["payee_ref"])
        if pay:
            out.write(f"P{pay}\n")
        memo = _sq(q, f["memo_ref"])
        if memo:
            out.write(f"M{memo}\n")
        cl = _qif_catline(q, f["catref"])
        if f["catref"] == 0 and (p[0x5A] & 0x10) and not (f["flags"] & 1):
            # Transfer-flagged row with no target handle (some Opening Balance rows): Quicken
            # writes it as a transfer to the row's own account.
            cl = f"[{name}]"
        if cl:
            out.write(f"L{cl}\n")
        addr = _address_lines(q, lid)
        if any(addr):                      # Quicken writes all five A lines when any is set
            for a in addr:
                out.write(f"A{a}\n")
        for s_cat, s_memo, s_amt in splits.get(lid, []):
            scl = _qif_catline(q, s_cat)
            out.write(f"S{scl if scl else ''}\n")
            sm = _sq(q, s_memo)
            if sm:
                out.write(f"E{sm}\n")
            out.write(f"${s_amt/100:.2f}\n")
        out.write("^\n")


def _qif_invest_block(out, q, aid, by_acct, secs, prices):
    """QIF !Type:Invst block for an investment (kind 8) account.
    Fields: D date, N action, Y security, I price, Q quantity, T amount (positive, omitted when 0),
    O commission, P payee, M memo, L transfer account, $ transferred amount."""
    name = q.accts[aid][1]
    out.write(f"!Account\nN{name}\nTInvst\n^\n!Type:Invst\n")
    # register reference (0xF7 +0x00) -> account id, to resolve the other side of a transfer (0x56)
    ref2acct = {}
    for p2 in q.records.get(0xF7, {}).values():
        if len(p2) >= 0x06:
            ref2acct[struct.unpack_from("<I", p2, 0)[0]] = struct.unpack_from("<H", p2, 0x04)[0]
    for lid, p in sorted(by_acct[aid], key=_register_order):
        f = _tf(p)
        inv = _tf_inv(p)
        act = inv["action"]
        qif_act = _INV_ACTIONS.get(act, (None, None))[0]
        out.write(f"D{f['month']:d}/{f['day']:d}/{f['year']:d}\n")
        if qif_act:
            out.write(f"N{qif_act}\n")
        sec = secs.get(inv["secref"])
        if sec and sec[0]:
            out.write(f"Y{sec[0]}\n")
        price = prices.get(lid)
        if price is not None and price != 0:
            out.write(f"I{price:.6f}\n")
        if inv["shares"] is not None and inv["shares"] != 0:
            qty = abs(inv["shares"])
            if act == 0x15 and SPLIT_RATIO_X10:   # StkSplit: Quicken writes the ratio x10
                qty *= 10
            out.write(f"Q{qty:.6f}\n")
        amt = _inv_txn_amount(p, act)
        if amt != 0:                       # omit the T line when the amount is zero
            out.write(f"T{amt/100:.2f}\n")
        comm = _inv_commission(p)
        if comm:
            out.write(f"O{comm/100:.2f}\n")
        pay = _sq(q, f["payee_ref"])
        if pay and qif_act != "Cash":      # Cash rows carry no payee
            out.write(f"P{pay}\n")
        memo = _sq(q, f["memo_ref"])
        if memo:
            out.write(f"M{memo}\n")
        # Transfer line: the other account comes from the category handle (0x4E) when it names an
        # account, else from the other side of the transfer (0x56 register ref). A self-transfer
        # (Cash / balance adjustment) names this account.
        # Transfer line: the other account comes from the category handle (0x4E) when it names a
        # real account, else from the other side of the transfer (0x56 register ref). A self-
        # transfer (Cash / balance adjustment) names this account. Income/expense categories
        # (kinds 0 and 1), including internal "_" categories, are not transfers.
        def _is_acct(ref):
            e = q.accts.get(ref)
            return e is not None and e[0] >= 3
        _CASH_XFER = ("XIn", "XOut", "BuyX", "SellX", "DivX", "IntIncX",
                      "ContribX", "WithdrwX", "RtrnCapX", "CGLongX", "CGShortX")
        xfer_acct = None
        if f["catref"] == aid or _is_acct(f["catref"]):
            xfer_acct = f["catref"]
        else:
            other_ref = struct.unpack_from("<I", p, 0x56)[0] if len(p) >= 0x5A else 0
            cand = ref2acct.get(other_ref)
            if cand is not None and cand != aid:
                xfer_acct = cand
            elif cand == aid and qif_act in _CASH_XFER:
                # cash-transfer action whose counterpart is in this account (e.g. a balancing
                # cash adjustment): a self-transfer
                xfer_acct = aid
        if xfer_acct is not None and q.accts.get(xfer_acct) is not None:
            out.write(f"L[{q.accts[xfer_acct][1]}]\n")
            if qif_act in _CASH_XFER:
                out.write(f"${amt/100:.2f}\n")   # transferred amount
        out.write("^\n")


def _ofx_esc(t):
    o = []
    for ch in t:
        if ch in "\r\n\t":
            o.append(" ")
        elif ch == "&":
            o.append("&amp;")
        elif ch == "<":
            o.append("&lt;")
        elif ch == ">":
            o.append("&gt;")
        elif 32 <= ord(ch) < 127:
            o.append(ch)
    return "".join(o).strip()


def _ofx_file(path, q, aid, by_acct, fitid, now):
    # Investment (kind 8) accounts are NOT exported to OFX: OFX <SECID> requires a registered
    # security identifier (CUSIP/ISIN/SEDOL), which Quicken's QDF does not store (it keeps only
    # the security name and ticker). A ticker is not a valid UNIQUEIDTYPE and cannot be labelled
    # CUSIP. Investment accounts are exported to QIF only (QIF identifies securities by name).
    kind, name = q.accts[aid]
    if kind == 8:
        return False
    accttype, is_cc = KIND_OFX.get(kind, ("CHECKING", False))
    trnrs = "CCSTMTTRNRS" if is_cc else "STMTTRNRS"
    stmtrs = "CCSTMTRS" if is_cc else "STMTRS"
    acctfrom = "CCACCTFROM" if is_cc else "BANKACCTFROM"
    msg = "CREDITCARDMSGSRSV1" if is_cc else "BANKMSGSRSV1"
    txns = sorted(by_acct[aid], key=_register_order)
    with open(path, "w", newline="", encoding="ascii", errors="ignore") as out:
        w = lambda s: out.write(s + "\r\n")
        for h in ("OFXHEADER:100", "DATA:OFXSGML", "VERSION:102", "SECURITY:NONE",
                  "ENCODING:USASCII", "CHARSET:1252", "COMPRESSION:NONE",
                  "OLDFILEUID:NONE", "NEWFILEUID:NONE"):
            w(h)
        w("")
        w("<OFX>")
        w("<SIGNONMSGSRSV1><SONRS><STATUS><CODE>0<SEVERITY>INFO</STATUS>")
        w(f"<DTSERVER>{now}<LANGUAGE>ENG</SONRS></SIGNONMSGSRSV1>")
        w(f"<{msg}><{trnrs}><TRNUID>{aid}<STATUS><CODE>0<SEVERITY>INFO</STATUS>")
        w(f"<{stmtrs}><CURDEF>USD")
        if is_cc:
            w(f"<{acctfrom}><ACCTID>{aid}</{acctfrom}>")
        else:
            w(f"<{acctfrom}><BANKID>000000000<ACCTID>{aid}<ACCTTYPE>{accttype}</{acctfrom}>")
        d0 = (f"{txns[0][1][0x08]+1900:04d}{txns[0][1][0x07]:02d}{txns[0][1][0x06]:02d}" if txns else now[:8])
        d1 = (f"{txns[-1][1][0x08]+1900:04d}{txns[-1][1][0x07]:02d}{txns[-1][1][0x06]:02d}" if txns else now[:8])
        w(f"<BANKTRANLIST><DTSTART>{d0}<DTEND>{d1}")
        bal = 0
        for lid, p in txns:
            f = _tf(p)
            bal += f["amount"]
            tt = "CHECK" if (f["checknum"] and f["checknum"] > 0) else ("CREDIT" if f["amount"] >= 0 else "DEBIT")
            w("<STMTTRN>")
            w(f"<TRNTYPE>{tt}")
            w(f"<DTPOSTED>{f['year']:04d}{f['month']:02d}{f['day']:02d}")
            w(f"<TRNAMT>{f['amount']/100:.2f}")
            w(f"<FITID>{_ofx_esc(fitid.get(lid, str(lid)))}")
            if f["checknum"] and f["checknum"] > 0:
                w(f"<CHECKNUM>{f['checknum']}")
            pay = _ofx_esc(_s(q, f["payee_ref"]))
            if pay:
                w(f"<NAME>{pay[:32]}")
            mm = _ofx_esc(_s(q, f["memo_ref"]))
            if mm:
                w(f"<MEMO>{mm[:255]}")
            w("</STMTTRN>")
        w("</BANKTRANLIST>")
        w(f"<LEDGERBAL><BALAMT>{bal/100:.2f}<DTASOF>{now}</LEDGERBAL>")
        w(f"</{stmtrs}></{trnrs}></{msg}>")
        w("</OFX>")


CSV_COLUMNS = ["account", "date", "amount", "payee", "memo", "check_num", "category",
               "cleared", "action", "security", "quantity", "price", "fitid", "address"]


def _csv_rows(q, aid, splits, by_acct, fitid, prices, secs):
    """Yield one dict per transaction (and per split line) for CSV output."""
    acct_name = q.accts[aid][1]
    is_inv = (q.accts[aid][0] == 8)
    for lid, p in sorted(by_acct[aid], key=_register_order):
        f = _tf(p)
        cl = _qif_catline(q, f["catref"]) or ""
        cleared = ""
        if f["flags"] & 0x1C:
            cleared = "reconciled" if (f["flags"] >> 0x17) & 1 else "cleared"
        row = {
            "account": acct_name,
            "date": f"{f['year']:04d}-{f['month']:02d}-{f['day']:02d}",
            "amount": f"{f['amount']/100:.2f}",
            "payee": _s(q, f["payee_ref"]),
            "memo": _s(q, f["memo_ref"]),
            "check_num": f["num"],
            "category": cl,
            "cleared": cleared,
            "action": "", "security": "", "quantity": "", "price": "",
            "fitid": fitid.get(lid, str(lid)),
            "address": "" if is_inv else "; ".join(a for a in _address_lines(q, lid) if a),
        }
        if is_inv:
            inv = _tf_inv(p)
            row["amount"] = f"{_inv_txn_amount(p, inv['action'])/100:.2f}"
            row["action"] = _INV_ACTIONS.get(inv["action"], ("", ""))[0]
            sec = secs.get(inv["secref"])
            row["security"] = sec[0] if sec else ""
            if inv["shares"] is not None:
                row["quantity"] = f"{inv['shares']:.6f}"
            pr = prices.get(lid)
            if pr is not None:
                row["price"] = f"{pr:.6f}"
        yield row
        # split lines (non-investment) as their own rows, marked in category
        for s_cat, s_memo, s_amt in splits.get(lid, []):
            scl = _qif_catline(q, s_cat) or ""
            yield {
                "account": acct_name,
                "date": row["date"],
                "amount": f"{s_amt/100:.2f}",
                "payee": row["payee"],
                "memo": _s(q, s_memo),
                "check_num": "",
                "category": scl,
                "cleared": "",
                "action": "split", "security": "", "quantity": "", "price": "",
                "fitid": "", "address": "",
            }


# --- QIF list sections: tags, categories, securities (written as Quicken does) ---
def _oneline(t):
    """Text for a QIF line: no line breaks, no trailing whitespace."""
    return t.replace("\r", " ").replace("\n", " ").rstrip()


def _qif_tags(out, q):
    """!Type:Tag from the 0x07f tag catalog: name at +0x04, optional description at +0x41."""
    recs = []
    for lid, p in sorted(q.records.get(0x7F, {}).items()):
        name = _oneline(p[4:].split(b"\0")[0].decode("cp1252", "replace"))
        desc = _oneline(p[0x41:].split(b"\0")[0].decode("cp1252", "replace")) if len(p) > 0x41 else ""
        if name:
            recs.append((name, desc))
    if recs:
        out.write("!Type:Tag\n")
        for name, desc in recs:
            out.write(f"N{name}\n" + (f"D{desc}\n" if desc else "") + "^\n")


def _qif_categories(out, q):
    """!Type:Cat from the 0x080 catalog (handles 0x1000 and up). N name, D description (string ID
    at +0x2B0), T tax-related (+0x2A9 mask 0x20), R tax-line reference (+0x2AD >> 4, written when
    above 1), I income / E expense (low nibble of +0x04). Hidden and internal "_" categories are
    listed; the ':ZZZZZ' placeholder sub-categories are not. Budget (B) lines are not written."""
    recs = []
    for lid, p in sorted(q.records.get(0x80, {}).items()):
        if lid < 0x1000 or len(p) < 0x2B4:
            continue
        kind = p[4] & 0x0F
        if kind not in (0, 1):
            continue
        name = p[5:].split(b"\0")[0].decode("cp1252", "replace")
        if not name or name.endswith(":ZZZZZ"):
            continue
        did = struct.unpack_from("<I", p, 0x2B0)[0]
        desc = _oneline(_s(q, did)) if did != 0xFFFFFFFF else ""
        recs.append((name, desc, bool(p[0x2A9] & 0x20), struct.unpack_from("<H", p, 0x2AD)[0] >> 4, kind))
    # Quicken's order: income, then expense; names starting "_" last in each group; otherwise
    # case-insensitive by name parts, so a parent precedes its sub-categories.
    recs.sort(key=lambda r: (r[4] != 0, r[0].startswith("_"), tuple(x.lower() for x in r[0].split(":"))))
    if recs:
        out.write("!Type:Cat\n")
        for name, desc, tax, ref, kind in recs:
            out.write(f"N{_oneline(name)}\n")
            if desc:
                out.write(f"D{desc}\n")
            if tax:
                out.write("T\n")
            if ref > 1:
                out.write(f"R{ref}\n")
            out.write("I\n" if kind == 0 else "E\n")
            out.write("^\n")


def _type_table(q):
    """Investment-type names from the file header record (0x001, on a kind-6 page outside the
    leaf chains): 32 entries of 6 bytes (string ID, flags, type code) at body +0x36. Index n of a
    security's +0xB3 is entry n (1-based)."""
    for n in range(1, q.npg):
        p = q.pg(n)
        if struct.unpack_from("<H", p, 0x24)[0] != 6:
            continue
        o = 0x30
        while o + 8 <= len(p):
            kind, size = struct.unpack_from("<HH", p, o)
            if kind == 0 and size == 0:
                break
            if kind & 0x8000 and (kind & 0x7FFF) == 1 and size >= 0x36 + 6 * 32:
                body = p[o + 8:o + 8 + size]
                return [_s(q, struct.unpack_from("<I", body, 0x36 + 6 * k)[0])
                        for k in range(32)]
            o += (8 + size + 7) & ~7
    return []


def _qif_securities(out, q):
    """!Type:Security per 0x0f2 security, sorted by name: N name, S ticker, T type name."""
    types = _type_table(q)
    recs = []
    for lid, p in q.records.get(0xF2, {}).items():
        name = _oneline(p[4:].split(b"\0")[0].decode("cp1252", "replace"))
        ticker = _oneline(p[0x91:].split(b"\0")[0].decode("cp1252", "replace")) if len(p) > 0x92 else ""
        idx = p[0xB3] if len(p) > 0xB3 else 0
        tname = types[idx - 1] if 1 <= idx <= len(types) else ""
        tname = "".join(c for c in tname if c.isprintable()).strip()   # some names carry stray bytes
        if name:
            recs.append((name, ticker, tname))
    for name, ticker, tname in sorted(recs, key=lambda r: r[0].lower()):
        out.write("!Type:Security\n" + f"N{name}\n" + (f"S{ticker}\n" if ticker else "")
                  + (f"T{tname}\n" if tname else "") + "^\n")


# --- QIF price list (!Type:Prices) from the .QPH stream ---
def _qph_series(d):
    """Parse a .QPH stream into [(kind, key, [((year, month, day), close, mask), ...])], where
    close is an exact Fraction (0 when the row has no close).
    Linked lists, followed by offset (see docs/securities.md in quicken-qdf-format): a 32-byte
    prefix, 51-byte series records, 54-byte quote rows. Kind 1 series are keyed by ticker, kind 2
    by security reference. Split rows (row kind 1) and unreadable chains are skipped."""
    from fractions import Fraction
    if not d or len(d) < 32 or struct.unpack_from("<I", d, 0)[0] != 4:
        return []
    out, seen_s = [], set()
    o = struct.unpack_from("<I", d, 4)[0]
    while o and o + 51 <= len(d) and o not in seen_s:
        seen_s.add(o)
        nxt, kind = struct.unpack_from("<II", d, o)
        key = (d[o + 8:o + 8 + 39].split(b"\0")[0].decode("cp1252", "replace") if kind == 1
               else struct.unpack_from("<H", d, o + 0x2D)[0])
        rows, seen_r = [], set()
        r = struct.unpack_from("<I", d, o + 0x2F)[0]
        while r and r + 54 <= len(d) and r not in seen_r:
            seen_r.add(r)
            nr, dt, _ptype, rkind, mask = struct.unpack_from("<IIIIH", d, r)
            if rkind == 0:
                day, mon, yr = dt & 0xFF, (dt >> 8) & 0xFF, (dt >> 16) & 0xFFFF
                lo, hi = struct.unpack_from("<II", d, r + 0x12)
                close = Fraction(lo) + Fraction(hi - 0x80000000, 10 ** 8) if (mask & 1) and hi >= 0x80000000 else Fraction(0)
                rows.append(((yr + 1900, mon, day), close, mask))
            r = nr
        out.append((kind, key, rows))
        o = nxt
    return out


_QPH_MASK_RANK = {1: 0, 3: 1, 7: 2, 15: 2, 9: 3}     # which of several same-day rows to keep


def _qph_best_by_date(rows):
    best = {}
    for date, close, mask in rows:                       # chain order; first wins on a tie
        rank = _QPH_MASK_RANK.get(mask, 4)
        if date not in best or rank < best[date][0]:
            best[date] = (rank, close)
    return {k: v[1] for k, v in best.items()}


def _qif_price(v):
    """Price text as Quicken writes it: empty for 0, a whole number plain, halves and quarters as
    'N a/b', otherwise two decimals, or the exact digits when there are more than two."""
    if v == 0:
        return ""
    w = int(v)
    f = v - w
    if f == 0:
        return str(w)
    if f.denominator in (2, 4):
        return f"{w} {f.numerator}/{f.denominator}"
    txt = f"{float(v):.8f}".rstrip("0")
    decimals = len(txt.split(".")[1])
    return f"{float(v):.{max(decimals, 2)}f}"


def _qif_price_date(y, m, d):
    return f"{m:2d}/{d:2d}{chr(39) if y >= 2000 else '/'}{y % 100:2d}"


def _qif_prices(out, q, qph):
    """!Type:Prices rows: for each security that has a ticker (sorted by name, as in the security
    list), its ticker series plus its security-reference series, by date; the ticker wins when
    both have a quote for a date. Rows with no price are written with an empty price."""
    series = _qph_series(qph)
    if not series:
        return
    by_ticker = collections.defaultdict(list)
    by_ref = collections.defaultdict(list)
    for kind, key, rows in series:
        (by_ticker if kind == 1 else by_ref)[key].append(rows)
    secs = []
    for lid, p in q.records.get(0xF2, {}).items():
        name = p[4:].split(b"\0")[0].decode("cp1252", "replace")
        ticker = p[0x91:].split(b"\0")[0].decode("cp1252", "replace") if len(p) > 0x92 else ""
        if ticker:
            secs.append((name, ticker, lid))
    for name, ticker, lid in sorted(secs, key=lambda s: s[0].lower()):
        merged = {}
        for rows in by_ref.get(lid, []):
            merged.update(_qph_best_by_date(rows))
        for rows in by_ticker.get(ticker, []):
            merged.update(_qph_best_by_date(rows))
        for date in sorted(merged):
            out.write(f'!Type:Prices\n"{ticker}",{_qif_price(merged[date])},"{_qif_price_date(*date)}"\n^\n')


def _qif_account_list(out, q):
    """The !Account list at the top of all_accounts.qif: every account, investment accounts
    included, as N name, T type (standard QIF names), D description (0x080 +0x2B0 string ID) and,
    for credit cards with a limit, L credit limit (0x0a3 +0x36, cents)."""
    a3 = {}
    for p in q.records.get(0xA3, {}).values():
        if len(p) >= 0x3E:
            a3[struct.unpack_from("<H", p, 4)[0]] = p
    # Quicken lists accounts by type (bank, card, asset, liability, investment), then by name
    for aid, (kind, name) in sorted(q.accts.items(), key=lambda kv: (kv[1][0], kv[1][1].lower())):
        if kind not in ACCOUNT_KINDS and kind != 8:
            continue
        out.write(f"N{name}\nT{'Invst' if kind == 8 else KIND_QIF.get(kind, 'Bank')}\n")
        cat = q.records.get(0x80, {}).get(aid)
        did = struct.unpack_from("<I", cat, 0x2B0)[0] if cat and len(cat) >= 0x2B4 else 0
        desc = _oneline(_s(q, did)) if did != 0xFFFFFFFF else ""
        if desc:
            out.write(f"D{desc}\n")
        if kind == 4 and aid in a3:
            limit = struct.unpack_from("<q", a3[aid], 0x36)[0]
            if limit > 0:
                out.write(f"L{limit / 100:,.2f}\n")
        out.write("^\n")


def convert(q, outdir, qph=None):
    os.makedirs(outdir, exist_ok=True)
    splits, by_acct = _collect(q)
    fitid = _fitid_map(q)
    prices = _price_map(q)
    secs = _securities(q)
    now = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
    accts = [a for a in sorted(by_acct) if q.accts.get(a)]
    txtotal = sum(len(by_acct[a]) for a in accts)

    with open(os.path.join(outdir, "all_accounts.qif"), "w", encoding="cp1252", errors="replace") as out:
        _qif_tags(out, q)
        _qif_categories(out, q)
        out.write("!Account\n")
        _qif_account_list(out, q)
        _qif_securities(out, q)
        for aid in accts:
            _qif_block(out, q, aid, splits, by_acct)
        _qif_prices(out, q, qph)

    # combined CSV (every account; 'account' column distinguishes them)
    with open(os.path.join(outdir, "all_accounts.csv"), "w", newline="", encoding="utf-8-sig") as cf:
        wr = csv.DictWriter(cf, fieldnames=CSV_COLUMNS)
        wr.writeheader()
        for aid in accts:
            for row in _csv_rows(q, aid, splits, by_acct, fitid, prices, secs):
                wr.writerow(row)

    used = {}
    names = []
    for aid in accts:
        base = _safe(q.accts[aid][1])
        used[base] = used.get(base, 0) + 1
        stem = base if used[base] == 1 else f"{base}_{used[base]}"
        with open(os.path.join(outdir, stem + ".qif"), "w", encoding="cp1252", errors="replace") as out:
            _qif_block(out, q, aid, splits, by_acct)
        with open(os.path.join(outdir, stem + ".csv"), "w", newline="", encoding="utf-8-sig") as cf:
            wr = csv.DictWriter(cf, fieldnames=CSV_COLUMNS)
            wr.writeheader()
            for row in _csv_rows(q, aid, splits, by_acct, fitid, prices, secs):
                wr.writerow(row)
        is_investment = (q.accts[aid][0] == 8)
        if not is_investment:
            _ofx_file(os.path.join(outdir, stem + ".ofx"), q, aid, by_acct, fitid, now)
        names.append((stem, len(by_acct[aid]), is_investment))
    return len(accts), txtotal, names


# =====================================================================================
#  Main  (drag-and-drop friendly)
# =====================================================================================
def _read_password_file(path):
    """First line of a password file, without the line ending (spaces are kept)."""
    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as f:
        return f.readline().rstrip("\r\n")


def _try_password(inpath, pw):
    """decrypt_qdf with a password; None if wrong or not usable (the key derivation hashes the
    password as single-byte text, so characters above U+00FF cannot match)."""
    try:
        return decrypt_qdf(inpath, pw)
    except UnicodeEncodeError:
        return None


def main():
    global SPLIT_RATIO_X10
    args = sys.argv[1:]
    if "--qif-spec-splits" in args:          # write stock-split ratios per the QIF spec (plain ratio)
        SPLIT_RATIO_X10 = False
        args = [a for a in args if a != "--qif-spec-splits"]
    args = [a for a in args if a != "--no-prompt"]   # handled at import time (NO_PROMPT)
    password_file = None
    rest = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--password-file" and i + 1 < len(args):
            password_file = args[i + 1]
            i += 2
        elif a.startswith("--password-file="):
            password_file = a.split("=", 1)[1]
            i += 1
        else:
            rest.append(a)
            i += 1
    args = rest
    if len(args) < 1:
        print("Quicken QDF exporter\n")
        print("Usage:  python qdf_export.py  \"path\\to\\Your Data.QDF\"  [--qif-spec-splits] [--no-prompt] [--password-file FILE]")
        print("   or:  drag a .QDF file onto this script.")
        print("  --qif-spec-splits  write stock-split ratios as the QIF spec describes (plain ratio)")
        print("  --no-prompt        never wait for keyboard input; exit status 0 on success, 1 on error")
        print("  --password-file F  read the data-file password from the first line of file F")
        print("                     (or set the QDF_PASSWORD environment variable)\n")
        _pause()
        return 1

    inpath = args[0]
    if not os.path.isfile(inpath):
        print(f"File not found: {inpath}")
        _pause()
        return 1

    # try no-password first; if that fails, ask for a password
    try:
        data = decrypt_qdf(inpath)
    except SystemExit as e:
        print(e)
        _pause()
        return 1
    if data is None:
        print("This file appears to be password-protected.")
        supplied = None
        if password_file:
            try:
                supplied = _read_password_file(password_file)
            except OSError as e:
                print(f"Cannot read password file: {e}")
                _pause()
                return 1
        elif os.environ.get("QDF_PASSWORD"):
            supplied = os.environ["QDF_PASSWORD"]
        if supplied is not None:
            data = _try_password(inpath, supplied)
            if data is None:
                print("The supplied password is incorrect." if not NO_PROMPT else
                      "The supplied password is incorrect (cannot ask again with --no-prompt).")
        if data is None and NO_PROMPT:
            if supplied is None:
                print("No password supplied. Use --password-file FILE or set QDF_PASSWORD.")
            return 1
        if data is None:
            import getpass
            for _ in range(3):
                pw = getpass.getpass("Enter the Quicken data-file password: ")
                data = _try_password(inpath, pw)
                if data is not None:
                    break
                print("  Incorrect password, try again.")
            if data is None:
                print("Could not decrypt the file.")
                _pause()
                return 1

    q = QDF(data)
    outdir = os.path.join(os.path.dirname(os.path.abspath(inpath)),
                          os.path.splitext(os.path.basename(inpath))[0] + "_export")
    naccts, ntx, names = convert(q, outdir, read_qph_stream(inpath))
    print(f"\nExported {ntx} transactions from {naccts} account(s) to:\n  {outdir}\n")
    print("  all_accounts.qif / all_accounts.csv  (combined)")
    for stem, n, is_inv in names:
        if is_inv:
            print(f"  {stem}.qif / {stem}.csv   ({n} transactions)  [investment: QIF/CSV only, no OFX]")
        else:
            print(f"  {stem}.qif / {stem}.ofx / {stem}.csv   ({n} transactions)")
    if any(is_inv for _, _, is_inv in names):
        print("\n  Note: investment accounts are exported to QIF and CSV only. OFX requires a")
        print("  registered security ID (CUSIP) that Quicken files do not contain, so they cannot")
        print("  be written as valid investment OFX.")
    print()
    _pause("Done. Press Enter to close...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
