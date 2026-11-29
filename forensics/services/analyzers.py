import hashlib, subprocess, json, re, math
from pathlib import Path

try:
    import yara
except:
    yara = None

def get_yara_rules():
    rules_dir = Path(__file__).parent.parent / "yara_rules"
    rules_dir.mkdir(exist_ok=True)
    rule_file = rules_dir / "default.yar"
    if not rule_file.exists():
        rule_file.write_text('''
rule Mimikatz { strings: $a="mimikatz" nocase $b="sekurlsa" nocase condition: any of them }
rule CobaltStrike { strings: $a="beacon" nocase $b="cobalt" nocase condition: any of them }
rule PowerShell_Empire { strings: $a="powershell -enc" nocase condition: $a }
rule Suspicious_PE { condition: uint16(0)==0x5A4D }
''')
    return rule_file

class ForensicsAnalyzer:
    def __init__(self, evidence):
        self.evidence = evidence
        self.file_path = Path(evidence.file.path) if evidence.file else None

    def run(self):
        from forensics.models import ForensicArtifact, TimelineEvent
        from django.utils import timezone

        if not self.file_path or not self.file_path.exists():
            return []

        data = self.file_path.read_bytes() if self.file_path.exists() else b""
        size = len(data)
        md5 = hashlib.md5(data).hexdigest() if data else ""
        sha1 = hashlib.sha1(data).hexdigest() if data else ""
        sha256 = hashlib.sha256(data).hexdigest() if data else ""

        self.evidence.md5 = md5
        self.evidence.sha256 = sha256
        self.evidence.sha1 = sha1
        self.evidence.size = size
        try:
            self.evidence.mime_type = subprocess.getoutput(f"file -b '{self.file_path}'")[:200]
        except:
            pass
        self.evidence.save()

        artifacts = []
        entropy = 0
        if data:
            sample = data[:1000000]
            freq = {}
            for b in sample:
                freq[b] = freq.get(b, 0) + 1
            entropy = -sum((c/len(sample)) * math.log2(c/len(sample)) for c in freq.values())
            high = entropy > 7.5
            flag = "HIGH - Packed/Encrypted" if high else ""
            artifacts.append(ForensicArtifact.objects.create(
                evidence=self.evidence,
                artifact_type='file_system',
                name=f'File Analysis: {self.evidence.name}',
                value=f'MD5: {md5}\nSHA256: {sha256}\nSize: {size}\nEntropy: {entropy:.2f} {flag}\nType: {self.evidence.mime_type}',
                metadata={'md5': md5, 'sha256': sha256, 'entropy': round(entropy,2)},
                confidence=100,
                is_malicious=high
            ))

        # YARA
        try:
            rule_file = get_yara_rules()
            if yara and rule_file.exists() and data:
                rules = yara.compile(filepath=str(rule_file))
                matches = rules.match(filepath=str(self.file_path))
                for m in matches:
                    artifacts.append(ForensicArtifact.objects.create(
                        evidence=self.evidence,
                        artifact_type='yara_match',
                        name=f'YARA: {m.rule}',
                        value=f'Rule {m.rule} matched',
                        metadata={'rule': m.rule},
                        is_malicious=True,
                        confidence=95
                    ))
        except Exception as e:
            print(f"YARA err {e}")

        # ExifTool
        try:
            out = subprocess.check_output(["exiftool", "-j", str(self.file_path)], text=True, timeout=10)
            exif_data = json.loads(out)[0] if out else {}
            if exif_data:
                artifacts.append(ForensicArtifact.objects.create(
                    evidence=self.evidence,
                    artifact_type='metadata',
                    name=f'Metadata: {self.evidence.name}',
                    value=json.dumps(exif_data, indent=2)[:5000],
                    metadata=exif_data,
                    confidence=100
                ))
        except:
            pass

        # IOCs
        try:
            if data:
                strings = re.findall(rb'[ -~]{6,}', data)
                found = set()
                for s in strings[:3000]:
                    txt = s.decode(errors='ignore')
                    if 'mimikatz' in txt.lower() or 'beacon' in txt.lower() or 'http://' in txt.lower() or 'https://' in txt.lower():
                        found.add(txt[:300])
                for ioc in list(found)[:20]:
                    artifacts.append(ForensicArtifact.objects.create(
                        evidence=self.evidence,
                        artifact_type='malware_ioc',
                        name=ioc[:200],
                        value=ioc,
                        is_malicious=True,
                        confidence=90
                    ))
        except:
            pass

        # Volatility if memory dump
        try:
            if self.file_path.suffix.lower() in ['.raw','.mem','.dmp','.vmem'] or size > 50*1024*1024:
                base = ["python3", "/opt/volatility3/vol.py", "-f", str(self.file_path)]
                info = subprocess.getoutput(f"{' '.join(base)} windows.info 2>&1 | head -80")
                pslist = subprocess.getoutput(f"{' '.join(base)} windows.pslist 2>&1 | head -150")
                artifacts.append(ForensicArtifact.objects.create(evidence=self.evidence, artifact_type='process', name='Volatility: windows.info', value=info[:5000]))
                artifacts.append(ForensicArtifact.objects.create(evidence=self.evidence, artifact_type='process', name='Volatility: pslist', value=pslist[:5000]))
        except:
            pass

        # Timeline
        try:
            TimelineEvent.objects.create(
                case=self.evidence.case,
                timestamp=timezone.now(),
                source=self.evidence.name,
                event_type='Evidence Analyzed',
                description=f'Analyzed {self.evidence.name} - {len(artifacts)} artifacts',
                evidence=self.evidence
            )
        except:
            pass

        return artifacts
