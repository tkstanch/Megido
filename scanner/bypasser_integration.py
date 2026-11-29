
from bypasser.fingerprints import identify_waf
from bypasser.encoding import EncodingTechniques

class FilterAnalysisIntegration:
    enabled = True
    def get_profile(self, target_url):
        try:
            return identify_waf(target_url)
        except Exception:
            return {"blocked": []}
    def apply_engine(self, payload_list, profile):
        try:
            return EncodingTechniques.apply_matrix(payload_list, profile)
        except Exception:
            return payload_list
