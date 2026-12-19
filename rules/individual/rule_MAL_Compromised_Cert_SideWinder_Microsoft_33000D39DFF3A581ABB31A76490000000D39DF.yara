import "pe"

rule MAL_Compromised_Cert_SideWinder_Microsoft_33000D39DFF3A581ABB31A76490000000D39DF {
   meta:
      description         = "Detects SideWinder with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-14"
      version             = "1.0"

      hash                = "fa4184bbc54d96dd968fb6d62d772f5feee6aef12bc4ce1d40a34cd959cf56a8"
      malware             = "SideWinder"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "JYCELIA ANNTAESHA MCKINLEY"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS EOC CA 03"
      cert_serial         = "33:00:0d:39:df:f3:a5:81:ab:b3:1a:76:49:00:00:00:0d:39:df"
      cert_thumbprint     = "e863126cb3239b934466e0aff7fe122db7997aba"
      cert_valid_from     = "2026-12-14"
      cert_valid_to       = "2026-12-17"

      country             = "US"
      state               = "ms"
      locality            = "Starkville"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS EOC CA 03" and
         sig.serial == "33:00:0d:39:df:f3:a5:81:ab:b3:1a:76:49:00:00:00:0d:39:df"
      )
}
