import "pe"

rule MAL_Compromised_Cert_SepoliaRAT_SSL_com_3806BF8B51C4A7749C904B29B291A74A {
   meta:
      description         = "Detects SepoliaRAT with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-01"
      version             = "1.0"

      hash                = "0337c9d1abea2300d58ae25879b5a2be6e19675ef2931cf8874500185bdd868f"
      malware             = "SepoliaRAT"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Infanni Charles"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "38:06:bf:8b:51:c4:a7:74:9c:90:4b:29:b2:91:a7:4a"
      cert_thumbprint     = "06a3ebd998612506b1492687ae4fad9f55f68d20"
      cert_valid_from     = "2026-12-01"
      cert_valid_to       = "2027-12-01"

      country             = "US"
      state               = "Louisiana"
      locality            = "Buras"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "38:06:bf:8b:51:c4:a7:74:9c:90:4b:29:b2:91:a7:4a"
      )
}
