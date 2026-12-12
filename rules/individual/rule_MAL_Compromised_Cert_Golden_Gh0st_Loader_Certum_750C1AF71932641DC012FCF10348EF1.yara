import "pe"

rule MAL_Compromised_Cert_Golden_Gh0st_Loader_Certum_750C1AF71932641DC012FCF10348EF1 {
   meta:
      description         = "Detects Golden Gh0st Loader with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-30"
      version             = "1.0"

      hash                = "d1dfef49455bec933799f1fd692b55099c21dbb65964a5c837a7c5e153864e57"
      malware             = "Golden Gh0st Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "王宏祥"
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Code Signing 2021 CA"
      cert_serial         = "75:0c:1a:f7:19:32:64:1d:c0:12:fc:f1:03:48:ef:1"
      cert_thumbprint     = "143fa4f56d243816c4ecf21409ccffc4fb9ee5b0"
      cert_valid_from     = "2026-10-30"
      cert_valid_to       = "2027-10-30"

      country             = "CN"
      state               = "山东省"
      locality            = "临沂市"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Code Signing 2021 CA" and
         sig.serial == "75:0c:1a:f7:19:32:64:1d:c0:12:fc:f1:03:48:ef:1"
      )
}
