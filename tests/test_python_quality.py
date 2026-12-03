import sys,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"scripts"));import python_quality

class CodeIntelligenceTests(unittest.TestCase):
 def test_flags_configured_patterns_without_execution(self):
  found=python_quality.scan(ROOT/"examples/unsafe_sample.py");rules={x["rule"] for x in found}
  self.assertTrue({"mutable-default","dynamic-eval","bare-except","empty-except"}.issubset(rules))
 def test_safe_sample_has_no_findings(self):self.assertEqual(python_quality.scan(ROOT/"examples/safer_sample.py"),[])
 def test_syntax_error_is_reported_not_executed(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"broken.py";p.write_text("def broken(:\n  pass\n")
   self.assertEqual(python_quality.scan(p)[0]["rule"],"syntax-error")
 def test_shell_and_pickle_patterns(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"risky.py";p.write_text("import pickle, subprocess\npickle.loads(data)\nsubprocess.run(cmd, shell=True)\n")
   rules={x["rule"] for x in python_quality.scan(p)};self.assertTrue({"pickle-loads","subprocess-shell-true"}.issubset(rules))
 def test_fail_on_none_is_explicitly_non_blocking_for_demo_fixture(self):
  import subprocess
  r=subprocess.run([sys.executable,str(ROOT/"scripts/python_quality.py"),str(ROOT/"examples/unsafe_sample.py"),"--fail-on","none"],capture_output=True,text=True)
  self.assertEqual(r.returncode,0,r.stdout+r.stderr)
 def test_skips_private_and_generated_tree(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);(root/"private").mkdir();(root/"private/data.py").write_text("eval('1')")
   (root/"safe.py").write_text("x=1")
   self.assertEqual(python_quality.scan(root),[])

if __name__=="__main__":unittest.main()
