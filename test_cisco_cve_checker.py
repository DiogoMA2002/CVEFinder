import unittest
import cisco_cve_checker as c

ROW=dict(id='TEST',model='SG350-28P',product_family='SG350',firmware='2.5.0.78',query_method='product')
ADV={'cves':['CVE-2019-1859']}
HTML='''<h2>Vulnerable Products</h2><table><tr><th>Cisco Software Release</th><th>Cisco Switches</th></tr><tr><td>Prior to 2.5.0.78</td><td>350 Series Managed Switches</td></tr></table><h2>Products Confirmed Not Vulnerable</h2><p>Only products listed in the Vulnerable Products section are known to be affected.</p><h2>Fixed Software</h2><h3>Fixed Releases</h3><table><tr><th>Cisco Software Release</th><th>Cisco Switches</th></tr><tr><td>2.5.0.78</td><td>350 Series Managed Switches</td></tr></table>'''
class Tests(unittest.TestCase):
    def test_numeric(self):
        self.assertTrue(c.compare_bound('1.4.10.6','>','1.2.7.76'))
        self.assertIsNone(c.compare_bound('15.2(4)E7','<','15.2.8'))
    def test_families(self):
        self.assertFalse(c.identity_matches(ROW,'350X Series Stackable Managed Switches'))
        self.assertFalse(c.identity_matches(ROW,'Cisco Business 350 Series Managed Switches'))
    def test_table(self):
        sections=c.parse_html(HTML)
        result=c.assess(ROW,None,'CVE-2019-1859',ADV,sections)
        self.assertEqual(result['fixed_version'],'2.5.0.78')
        self.assertEqual(result['vulnerability_status'],'NOT_AFFECTED')
        result=c.assess(dict(ROW,firmware='2.5.0.77'),None,'CVE-2019-1859',ADV,sections)
        self.assertEqual(result['vulnerability_status'],'VULNERABLE')
    def test_relationship(self):
        tree={'branches':[{'name':'SG350-28P','category':'product_name','product':{'product_id':'hw'}},{'name':'2.5.0.78','category':'product_version','product':{'product_id':'sw'}}], 'relationships':[{'category':'installed_on','product_reference':'sw','relates_to_product_reference':'hw','full_product_name':{'product_id':'combo'}}]}
        doc={'product_tree':tree,'vulnerabilities':[{'cve':'CVE-2019-1859','product_status':{'known_not_affected':['combo']}}]}
        self.assertEqual(c.assess(ROW,doc,'CVE-2019-1859',ADV)['vulnerability_status'],'NOT_AFFECTED')
    def test_multicve(self):
        result=c.assess(ROW,None,'CVE-2019-1859',{'cves':['CVE-2019-1859','CVE-2019-1860']},c.parse_html(HTML))
        self.assertEqual(result['fixed_version'],'')
    def test_range(self):
        self.assertEqual(c.bounds('1.2.0.0 through 1.4.0.0'),[('>=','1.2.0.0'),('<=','1.4.0.0')])
if __name__=='__main__': unittest.main()
