import "pe"

rule MAL_Compromised_Cert_GhostPulse_SSL_com_28215851BCDCE6CD80CF514B7E31D0F1 {
   meta:
      description         = "Detects GhostPulse with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-02"
      version             = "1.0"

      hash                = "bca7ae96f320c6b67003faf7a0af55dfd2f633d363053f3d62c9e546c331de73"
      malware             = "GhostPulse"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Dikevous Whatley"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "28:21:58:51:bc:dc:e6:cd:80:cf:51:4b:7e:31:d0:f1"
      cert_thumbprint     = "aea318347ad82ea587a0598a34935b50e69e39df"
      cert_valid_from     = "2026-12-02"
      cert_valid_to       = "2027-12-02"

      country             = "US"
      state               = "Texas"
      locality            = "Sherman"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "28:21:58:51:bc:dc:e6:cd:80:cf:51:4b:7e:31:d0:f1"
      )
}
