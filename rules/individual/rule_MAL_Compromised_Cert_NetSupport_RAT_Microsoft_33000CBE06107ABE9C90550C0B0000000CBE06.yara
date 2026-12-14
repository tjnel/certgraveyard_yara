import "pe"

rule MAL_Compromised_Cert_NetSupport_RAT_Microsoft_33000CBE06107ABE9C90550C0B0000000CBE06 {
   meta:
      description         = "Detects NetSupport RAT with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-10"
      version             = "1.0"

      hash                = "0cea423a48cbbf933bc1f91f36cdb08fecedc2445864cc1edd78cd879c66245e"
      malware             = "NetSupport RAT"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "KEVIN HOLLOWAY"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS EOC CA 04"
      cert_serial         = "33:00:0c:be:06:10:7a:be:9c:90:55:0c:0b:00:00:00:0c:be:06"
      cert_thumbprint     = "7389966f1e002705d539f3e25e76f6d9bfcc2f77"
      cert_valid_from     = "2026-12-10"
      cert_valid_to       = "2026-12-13"

      country             = "US"
      state               = "fl"
      locality            = "Winter Springs"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS EOC CA 04" and
         sig.serial == "33:00:0c:be:06:10:7a:be:9c:90:55:0c:0b:00:00:00:0c:be:06"
      )
}
