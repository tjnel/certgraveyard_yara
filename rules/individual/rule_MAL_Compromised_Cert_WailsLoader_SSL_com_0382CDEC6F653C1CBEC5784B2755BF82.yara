import "pe"

rule MAL_Compromised_Cert_WailsLoader_SSL_com_0382CDEC6F653C1CBEC5784B2755BF82 {
   meta:
      description         = "Detects WailsLoader with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-02"
      version             = "1.0"

      hash                = "da9b22e1a493b889c3cd4d55d0933cf394789b0a8acc4d94defe2af141ea6fc6"
      malware             = "WailsLoader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "ZA-ZA d.o.o."
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "03:82:cd:ec:6f:65:3c:1c:be:c5:78:4b:27:55:bf:82"
      cert_thumbprint     = "81301624c589dcec3cd466ac771f11d39368955d31aed3e77007c465cf89fb39"
      cert_valid_from     = "2026-10-02"
      cert_valid_to       = "2027-10-02"

      country             = "HR"
      state               = "Primorje-Gorski Kotar County"
      locality            = "Viškovo"
      email               = "???"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "03:82:cd:ec:6f:65:3c:1c:be:c5:78:4b:27:55:bf:82"
      )
}
