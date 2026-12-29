import "pe"

rule MAL_Compromised_Cert_LeaksPublic_Stealer_SSL_com_20191020F1F9B9B5124B2B2846B9E664 {
   meta:
      description         = "Detects LeaksPublic Stealer with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-07-23"
      version             = "1.0"

      hash                = "d64d80c437e834a588dafe114ebbeed3cd9f96e0b912e0e015aa007f69183dc8"
      malware             = "LeaksPublic Stealer"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Aline da Silva Soares"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "20:19:10:20:f1:f9:b9:b5:12:4b:2b:28:46:b9:e6:64"
      cert_thumbprint     = "09e43d82b8cf116b6acfda3b91a2400b6675f26b"
      cert_valid_from     = "2026-07-23"
      cert_valid_to       = "2027-07-23"

      country             = "BR"
      state               = "São Paulo"
      locality            = "São Paulo"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "20:19:10:20:f1:f9:b9:b5:12:4b:2b:28:46:b9:e6:64"
      )
}
