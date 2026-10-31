import com.example.dns.filter.parse.*;
import com.example.dns.filter.rule.*;
var parsed = RuleParser.parseList("a.example.com 1.2.3.4\nb.example.com origin.example.net\nx.example.com y.example.net\ny.example.net x.example.com", "rewrite");
var g = FilterRuleGroup.builder("r").type(RuleGroupType.REWRITE).addRules(parsed).build();
System.out.println("count="+g.ruleCount()+" warnings="+g.warnings());
/exit
