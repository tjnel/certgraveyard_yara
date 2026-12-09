import "pe"

rule MAL_Compromised_Cert_Nizlo_RMM_Loader_SSL_com_D9394DDCCA89FD4844977D2589286D3 {
   meta:
      description         = "Detects Nizlo RMM Loader with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-09-17"
      version             = "1.0"

      hash                = "3c458b7abc7d9fec591aaf25d999562452a64a6f07660f3c09eda8090c3d38c0"
      malware             = "Nizlo RMM Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "CLOUD 84 HOLDINGS, LLC"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "d9:39:4d:dc:ca:89:fd:48:44:97:7d:25:89:28:6d:3"
      cert_thumbprint     = "5ca1482cd4f645276a6d369c05a6262ce8cc39fe"
      cert_valid_from     = "2026-09-17"
      cert_valid_to       = "2027-09-17"

      country             = "US"
      state               = "Florida"
      locality            = "Ocala"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "d9:39:4d:dc:ca:89:fd:48:44:97:7d:25:89:28:6d:3"
      )
}
