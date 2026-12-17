import "pe"

rule MAL_Compromised_Cert_HijackLoader_SSL_com_491E652658756F1D8156318495294FC9 {
   meta:
      description         = "Detects HijackLoader with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-10"
      version             = "1.0"

      hash                = "7294ef15dc773fed183b56fab64af8a74eec5fd85a80320d3b7a598bdb7c43a9"
      malware             = "HijackLoader"
      malware_type        = "Unknown"
      malware_notes       = "https://rogueauthority.org/fake-prusaslicer-affinity-installers-github-desktop-backdoor"

      signer              = "Roberto Carrillo"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "49:1e:65:26:58:75:6f:1d:81:56:31:84:95:29:4f:c9"
      cert_thumbprint     = "5dc5482657b23c62bb5b9e9718197fa49cc4459f"
      cert_valid_from     = "2026-11-10"
      cert_valid_to       = "2027-11-10"

      country             = "US"
      state               = "Texas"
      locality            = "Killeen"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "49:1e:65:26:58:75:6f:1d:81:56:31:84:95:29:4f:c9"
      )
}
