import "pe"

rule MAL_Compromised_Cert_Unknown_SSL_com_CEBFA81DE5DB37A7ADD32315B7984A2 {
   meta:
      description         = "Detects Unknown with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-01"
      version             = "1.0"

      hash                = "c38232d5a2a763a1b14c165d295b53e47bf58eae43f8b5f5f5df19a96de2c8c8"
      malware             = "Unknown"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Sylabiz Software OÜ"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "ce:bf:a8:1d:e5:db:37:a7:ad:d3:23:15:b7:98:4a:2"
      cert_thumbprint     = "7d0c319f19a874a36feebb314fdc86cd2e580377"
      cert_valid_from     = "2026-10-01"
      cert_valid_to       = "2027-10-01"

      country             = "EE"
      state               = "Harju County"
      locality            = "Tallinn"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "ce:bf:a8:1d:e5:db:37:a7:ad:d3:23:15:b7:98:4a:2"
      )
}
