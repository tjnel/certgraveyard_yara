import "pe"

rule MAL_Compromised_Cert_HijackLoader_Sectigo_958C01471C200EB638AA85115CBDA464 {
   meta:
      description         = "Detects HijackLoader with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-04"
      version             = "1.0"

      hash                = "676ab3e0e834ee9b2054fe8ebb43aad2beee29ca8e8cce42600da93d15341c03"
      malware             = "HijackLoader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "BRKS Video Tech LLC"
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "95:8c:01:47:1c:20:0e:b6:38:aa:85:11:5c:bd:a4:64"
      cert_thumbprint     = "40071bc045064c1bf74a5256513f0511460817dd"
      cert_valid_from     = "2026-12-04"
      cert_valid_to       = "2027-12-04"

      country             = "US"
      state               = "Mississippi"
      locality            = "---"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "95:8c:01:47:1c:20:0e:b6:38:aa:85:11:5c:bd:a4:64"
      )
}
