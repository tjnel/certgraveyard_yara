import "pe"

rule MAL_Compromised_Cert_Unknown_DigiCert_B09667EC6435CF744E627ACFEBC22B6 {
   meta:
      description         = "Detects Unknown with compromised cert (DigiCert)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-24"
      version             = "1.0"

      hash                = "8c8b777e31a71584456c25bd4398433c125e0faf037fa385b4dae991e3353e6f"
      malware             = "Unknown"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Baxter Healthcare Corporation"
      cert_issuer_short   = "DigiCert"
      cert_issuer         = "DigiCert G5 CS ECC SHA384 2021 CA1"
      cert_serial         = "b0:96:67:ec:64:35:cf:74:4e:62:7a:cf:eb:c2:2b:6"
      cert_thumbprint     = "fd805f7b57ef5b72b16b7ba480474a224de48b53"
      cert_valid_from     = "2026-11-24"
      cert_valid_to       = "2027-11-23"

      country             = "US"
      state               = "Illinois"
      locality            = "Deerfield"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "DigiCert G5 CS ECC SHA384 2021 CA1" and
         sig.serial == "b0:96:67:ec:64:35:cf:74:4e:62:7a:cf:eb:c2:2b:6"
      )
}
