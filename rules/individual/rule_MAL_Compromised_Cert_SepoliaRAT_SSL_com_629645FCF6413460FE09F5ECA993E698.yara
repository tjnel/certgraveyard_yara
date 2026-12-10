import "pe"

rule MAL_Compromised_Cert_SepoliaRAT_SSL_com_629645FCF6413460FE09F5ECA993E698 {
   meta:
      description         = "Detects SepoliaRAT with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-05"
      version             = "1.0"

      hash                = "700ea5fe60889281272c453cf14323b16016215653f51292d6d08cb52acd7912"
      malware             = "SepoliaRAT"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Joseph Ermitano"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "62:96:45:fc:f6:41:34:60:fe:09:f5:ec:a9:93:e6:98"
      cert_thumbprint     = "3345634be79a388f10044ceb6a702c1d0754277c"
      cert_valid_from     = "2026-11-05"
      cert_valid_to       = "2027-11-05"

      country             = "US"
      state               = "Nevada"
      locality            = "Las Vegas"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "62:96:45:fc:f6:41:34:60:fe:09:f5:ec:a9:93:e6:98"
      )
}
