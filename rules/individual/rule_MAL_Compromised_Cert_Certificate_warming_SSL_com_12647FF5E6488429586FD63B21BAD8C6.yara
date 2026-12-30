import "pe"

rule MAL_Compromised_Cert_Certificate_warming_SSL_com_12647FF5E6488429586FD63B21BAD8C6 {
   meta:
      description         = "Detects Certificate warming with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-31"
      version             = "1.0"

      hash                = "f54074ec9f5fae8f2d5a8b5051a33cd23215672fc4ed5d1b0f12976e12d9a463"
      malware             = "Certificate warming"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Amber Brown"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "12:64:7f:f5:e6:48:84:29:58:6f:d6:3b:21:ba:d8:c6"
      cert_thumbprint     = "4ac303309eb7b1e587c91bc7cf1757ff8eaa8173"
      cert_valid_from     = "2026-10-31"
      cert_valid_to       = "2027-10-31"

      country             = "US"
      state               = "Texas"
      locality            = "Lubbock"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "12:64:7f:f5:e6:48:84:29:58:6f:d6:3b:21:ba:d8:c6"
      )
}
