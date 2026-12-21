import "pe"

rule MAL_Compromised_Cert_RMMLoader_Certum_E2312F078CF39DE9014E9EC697CE169 {
   meta:
      description         = "Detects RMMLoader with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-15"
      version             = "1.0"

      hash                = "068fe40278b540396a658b0a2b6c1338fb496b2cc1512ab598bc84386a39370c"
      malware             = "RMMLoader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "龙康"
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Code Signing 2021 CA"
      cert_serial         = "e2:31:2f:07:8c:f3:9d:e9:01:4e:9e:c6:97:ce:16:9"
      cert_thumbprint     = "571f946695bd6be29682a42f1813ffcae9a8b142"
      cert_valid_from     = "2026-12-15"
      cert_valid_to       = "2027-12-15"

      country             = "CN"
      state               = "湖南省"
      locality            = "靖州苗族侗族自治县"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Code Signing 2021 CA" and
         sig.serial == "e2:31:2f:07:8c:f3:9d:e9:01:4e:9e:c6:97:ce:16:9"
      )
}
