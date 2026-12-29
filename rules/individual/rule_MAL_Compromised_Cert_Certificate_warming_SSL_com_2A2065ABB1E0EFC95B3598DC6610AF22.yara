import "pe"

rule MAL_Compromised_Cert_Certificate_warming_SSL_com_2A2065ABB1E0EFC95B3598DC6610AF22 {
   meta:
      description         = "Detects Certificate warming with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-03"
      version             = "1.0"

      hash                = "8d8d63f7b21ea1d707c01e011d1bf3be35685b657dfa860a0e411be9f0608a4c"
      malware             = "Certificate warming"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Samantha Barrett"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "2a:20:65:ab:b1:e0:ef:c9:5b:35:98:dc:66:10:af:22"
      cert_thumbprint     = "279edfd31ecb39b1c2e391870da9214121389c66"
      cert_valid_from     = "2026-10-03"
      cert_valid_to       = "2027-10-03"

      country             = "US"
      state               = "Florida"
      locality            = "Coconut Creek"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "2a:20:65:ab:b1:e0:ef:c9:5b:35:98:dc:66:10:af:22"
      )
}
