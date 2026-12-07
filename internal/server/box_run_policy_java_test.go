package server

import (
	"testing"

	"github.com/footprintai/containarium/internal/runhook"
)

// Java builds (#4035, #3972): BUILD_TOOLS runs the managed `mvn` and `gradle`
// test and build commands. Bare `java`, Maven's exec plugin and the
// repository-committed wrappers stay refused. Decided by the same permission
// hook a run uses.
func TestBoxRunPolicy_JavaBuildCommands(t *testing.T) {
	decide := func(level, cmd string) runhook.Decision {
		p, err := boxRunPolicyFor(level)
		if err != nil {
			t.Fatal(err)
		}
		return runhook.Decide(runhook.Config{LevelAllowed: p.Allowed, LevelDenied: p.Denied}, cmd)
	}
	allowed := []string{
		"mvn test", "mvn verify", "mvn -B test", "mvn -B verify",
		"mvn test -Dtest=FooTest", "mvn -B verify -DskipITs",
		"mvn test -Dexec.skip=true", "mvn test -Dtest=ExecutorTest",
		"gradle test", "gradle build", "gradle test --tests com.example.FooTest",
		"gradle build --no-daemon", "cd sub && mvn -B test", "gradle test | tail -n 20",
	}
	refused := []string{
		"java", "java -version", "java -jar app.jar", "javac Main.java",
		"mvn", "mvn install", "mvn deploy", "mvn package", "mvn -B", "mvn -X test",
		"gradle", "gradle run", "gradle publish", "gradlew test",
		"./gradlew test", "./mvnw test", "sh gradlew test", "mvnw verify",
		"mvn exec:java", "mvn exec:exec", "mvn -B exec:java",
		"mvn test && java -jar app.jar", "gradle test; ./gradlew build",
		"mvn testx", "gradle builds",
	}
	for _, cmd := range allowed {
		for _, level := range []string{"build_tools", "full_sudo"} {
			if d := decide(level, cmd); d.Verdict != runhook.VerdictDefer {
				t.Errorf("%s: Decide(%q) = %+v, want it left to the level's rules", level, cmd, d)
			}
		}
		if d := decide("none", cmd); d.Verdict != runhook.VerdictDeny {
			t.Errorf("none: Decide(%q) = %+v, want deny", cmd, d)
		}
	}
	for _, cmd := range refused {
		for _, level := range []string{"none", "build_tools", "full_sudo"} {
			if d := decide(level, cmd); d.Verdict != runhook.VerdictDeny {
				t.Errorf("%s: Decide(%q) = %+v, want deny", level, cmd, d)
			}
		}
	}

	// An exec goal appended after an allowed goal, which the allow rule's
	// trailing `*` would otherwise carry. Refused at every level.
	smuggled := []string{
		"mvn test exec:java", "mvn -B verify exec:exec -Dexec.executable=sh",
		"mvn verify -q exec:java", "mvn test 'exec:java'", "mvn test\texec:java",
		"mvn test org.codehaus.mojo:exec-maven-plugin:java",
		"mvn -B test org.codehaus.mojo:exec-maven-plugin:3.5.0:exec",
	}
	for _, cmd := range smuggled {
		for _, level := range []string{"none", "build_tools", "shell", "full_sudo"} {
			if d := decide(level, cmd); d.Verdict != runhook.VerdictDeny {
				t.Errorf("%s: Decide(%q) = %+v, want deny", level, cmd, d)
			}
		}
	}
}
