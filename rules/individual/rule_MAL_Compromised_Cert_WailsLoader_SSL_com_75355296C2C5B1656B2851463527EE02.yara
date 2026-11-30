import "pe"

rule MAL_Compromised_Cert_WailsLoader_SSL_com_75355296C2C5B1656B2851463527EE02 {
   meta:
      description         = "Detects WailsLoader with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-20"
      version             = "1.0"

      hash                = "9a09cc9e36f6fdb346b1a00cb2a5d9e8c458cde9da2545004e811d1b5dc08125"
      malware             = "WailsLoader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "A-core OÜ"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "75:35:52:96:c2:c5:b1:65:6b:28:51:46:35:27:ee:02"
      cert_thumbprint     = "d468f3c958fe84f0d89d995df40f916171af1350aacf4a0ad4e890d6a7fbd680"
      cert_valid_from     = "2026-11-20"
      cert_valid_to       = "2027-11-20"

      country             = "EE"
      state               = "Harju County"
      locality            = "Tallinn"
      email               = "???"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "75:35:52:96:c2:c5:b1:65:6b:28:51:46:35:27:ee:02"
      )
}
