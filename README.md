================================================================================
VULNERABILITY ADVISORY — MasonRAT / NepTune C2 panel
Pre-auth arbitrary file write -> code execution
================================================================================

Class       : path traversal in file upload -> arbitrary write -> RCE
Product     : MasonRAT / NepTune C2 panel (operator-side panel)
Auth model  : static shared key only (default "MasonRAT")
Severity    : critical
CVE         : none — RAT panel, no vendor
Author      : sHgA3
Date        : 2026-12-28

--------------------------------------------------------------------------------
1. SUMMARY
--------------------------------------------------------------------------------
The MasonRAT / NepTune operator panel exposes a file-upload command whose
"folder" field is concatenated into the destination write path without
normalization. A remote client holding the panel's shared key can place
arbitrary files anywhere writable by the panel user via "..\" traversal.
Combined with the panel's plugin loading and the operator's Startup folder,
this yields code execution and persistence on the operator machine.

--------------------------------------------------------------------------------
2. PROTOCOL
--------------------------------------------------------------------------------
packet  = ascii(len(ct)) + 0x00 + ct
ct      = AES-ECB( MD5(key).digest(), pad(pt, 16) )
key     = "MasonRAT" (default)
SPL     = "MasonGroup"

commands
  GETWCamPlu   -> reply "WBCM"   + SPL + b64(Plugins\WebCam.dll)
  GETWmicPlu   -> reply "MICL"   + SPL + b64(Plugins\Microphone.dll)
  GETWsoundPlu -> reply "Wsound" + SPL + b64(Plugins\WSound.dll)
  downloadedfile + SPL + b64(data) + SPL + filename + SPL + folder
       -> writes Downloads\<folder>\<filename>

--------------------------------------------------------------------------------
3. ROOT CAUSE
--------------------------------------------------------------------------------
"folder" is used as a path component verbatim. No canonicalization, no check
for "..", absolute paths, or drive letters, and no prefix verification after
resolving under Downloads. The only barrier is the static shared key, which is
default and guessable.

--------------------------------------------------------------------------------
4. IMPACT
--------------------------------------------------------------------------------
- arbitrary file write as the panel user
- drop a malicious DLL into Plugins\ -> code execution when the operator's
  client loads the plugin
- write into the operator's Startup folder -> persistence on next logon
- no valid credential required beyond the default static key

--------------------------------------------------------------------------------
5. EXPLOIT CHAIN (conceptual)
--------------------------------------------------------------------------------
1. TCP to panel port, derive MD5("MasonRAT").
2. Read a plugin through the panel's read gadget (fixed path, as backup).
3. Send downloadedfile with folder = "..\Plugins" and a crafted DLL -> the file
   lands in Plugins\ outside the intended Downloads base.
4. The DLL is loaded by the operator client -> code execution.
5. Same primitive with folder pointing at
   Users\<user>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup
   -> persistence on next logon.

reference invocation (persistence via Startup sweep):

  python Nep.py --host <PANEL_IP> --port <PANEL_PORT> --key MasonRAT \
      persist --local payload.bat --name "NeptuneRAT.vbs"

--------------------------------------------------------------------------------
6. IOCs
--------------------------------------------------------------------------------
default key      MasonRAT
separator        MasonGroup
commands         downloadedfile, GETWCamPlu, GETWmicPlu, GETWsoundPlu
reply tags       WBCM, MICL, Wsound
default port     FILL: observe panel config
probe marker     MASONRAT-PREAUTH-RCE-PROOF-
persist filename NeptuneRAT.vbs (observed in reference invocation)

--------------------------------------------------------------------------------
7. DETECTION
--------------------------------------------------------------------------------
Panel framing on the wire: ascii digits + 0x00 + 16-byte-aligned ciphertext
from the client. Zeek:

@load base/frameworks/notice

module MasonPanel;

export {
    redef enum Notice::Type += { MasonRAT_Panel_Framing };
}

event tcp_payload(c: connection, is_orig: bool, payload: string)
{
    if ( ! is_orig )
        return;
    local n = 0;
    while ( n < |payload| && payload[n] >= 48 && payload[n] <= 57 )
        ++n;
    if ( n == 0 || n >= |payload| || payload[n] != 0 )
        return;
    local ct = |payload| - (n + 1);
    if ( ct > 0 && ct % 16 == 0 )
        NOTICE([$note=MasonRAT_Panel_Framing,
                $msg="possible MasonRAT/NepTune panel encrypted framing",
                $c=c]);
}

Panel binary — command-set strings:

rule NepTuneRAT_MasonPanel_Bin {
    meta:
        author = "sHgA3"
        description = "MasonRAT / NepTune panel — protocol command set"
        date = "2026-12-28"
    strings:
        $c1 = "downloadedfile" ascii
        $c2 = "GETWCamPlu" ascii
        $c3 = "GETWmicPlu" ascii
        $c4 = "GETWsoundPlu" ascii
        $c5 = "MasonGroup" ascii
        $c6 = "WBCM" ascii
        $c7 = "MICL" ascii
        $c8 = "Plugins\\WebCam.dll" ascii
    condition:
        filesize < 100MB and 4 of them
}

--------------------------------------------------------------------------------
8. MITIGATION
--------------------------------------------------------------------------------
- rotate the shared key per install; do not ship a default
- canonicalize "folder"; reject "..", absolute paths, drive letters; resolve
  under Downloads and verify the resulting prefix
- bind the panel to localhost / VPN; require per-session auth token
- hash- or sign-verify DLLs in Plugins\ before load

--------------------------------------------------------------------------------
9. NOTES
--------------------------------------------------------------------------------
chain is static analysis of the panel protocol and upload handler; not
exercised against a live panel.
================================================================================



shga3 - old mootoo - 3tb
