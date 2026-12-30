import "pe"

rule MAL_Compromised_Cert_Certificate_warming_SSL_com_7DE6324458EAEB5D82EEA19F4BD99754 {
   meta:
      description         = "Detects Certificate warming with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-06"
      version             = "1.0"

      hash                = "0084ea57df0df87d5610a8816778beff5ed6b0cbdbba14933cdb7a2e14be5e37"
      malware             = "Certificate warming"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Candy Franklin"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "7d:e6:32:44:58:ea:eb:5d:82:ee:a1:9f:4b:d9:97:54"
      cert_thumbprint     = "f3a69d0196e05f0e99593067092b237fc02d6b60"
      cert_valid_from     = "2026-11-06"
      cert_valid_to       = "2027-11-06"

      country             = "US"
      state               = "Alabama"
      locality            = "Talladega"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "7d:e6:32:44:58:ea:eb:5d:82:ee:a1:9f:4b:d9:97:54"
      )
}
