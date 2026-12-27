import "pe"

rule MAL_Compromised_Cert_SideWinder_Microsoft_33000DDCA7CBA4493664FE2AEA0000000DDCA7 {
   meta:
      description         = "Detects SideWinder with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-18"
      version             = "1.0"

      hash                = "9b9111b1553df67fe7ab6a683d9677f0e8427dc1994e7558a41df3009ae6f3f1"
      malware             = "SideWinder"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "JYCELIA ANNTAESHA MCKINLEY"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS EOC CA 03"
      cert_serial         = "33:00:0d:dc:a7:cb:a4:49:36:64:fe:2a:ea:00:00:00:0d:dc:a7"
      cert_thumbprint     = "819b5e8cf944e05a27b4623d266c7d753afd3b41"
      cert_valid_from     = "2026-12-18"
      cert_valid_to       = "2026-12-21"

      country             = "US"
      state               = "ms"
      locality            = "Starkville"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS EOC CA 03" and
         sig.serial == "33:00:0d:dc:a7:cb:a4:49:36:64:fe:2a:ea:00:00:00:0d:dc:a7"
      )
}
