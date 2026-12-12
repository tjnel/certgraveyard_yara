import "pe"

rule MAL_Compromised_Cert_GhostPulse_SSL_com_301B4F8173D3298A1D19A860D2521494 {
   meta:
      description         = "Detects GhostPulse with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-13"
      version             = "1.0"

      hash                = "ef20a08719778fde46a75a56ba5e67c3cbe84baef9cc6da6823cdc2c23c713f5"
      malware             = "GhostPulse"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Danielle Garcia"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "30:1b:4f:81:73:d3:29:8a:1d:19:a8:60:d2:52:14:94"
      cert_thumbprint     = "97a6150937786919d5e0c7bca67bb96700a0fbf1"
      cert_valid_from     = "2026-11-13"
      cert_valid_to       = "2027-11-13"

      country             = "US"
      state               = "New York"
      locality            = "Staten Island"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "30:1b:4f:81:73:d3:29:8a:1d:19:a8:60:d2:52:14:94"
      )
}
