import "pe"

rule MAL_Compromised_Cert_FakeNmap_SSL_com_5CD9AFF116356327BAA1939A302C499E {
   meta:
      description         = "Detects FakeNmap with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-11"
      version             = "1.0"

      hash                = "e0fb4089f2d9d166a9e57b997c7c2026b9db8df79ea5ce4cd825b291a2c0f504"
      malware             = "FakeNmap"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Arnie Rutland"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "5c:d9:af:f1:16:35:63:27:ba:a1:93:9a:30:2c:49:9e"
      cert_thumbprint     = "b8a8e9511d8ef1ca840d3e309daecb0c750b6325"
      cert_valid_from     = "2026-11-11"
      cert_valid_to       = "2027-11-11"

      country             = "US"
      state               = "Tennessee"
      locality            = "Covington"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "5c:d9:af:f1:16:35:63:27:ba:a1:93:9a:30:2c:49:9e"
      )
}
