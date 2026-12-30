package et.superapp.identity;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import org.junit.jupiter.api.Test;

class ArchitectureTest {
    private final JavaClasses classes = new ClassFileImporter()
            .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
            .importPackages("et.superapp.identity");

    @Test
    void domainDependsOnNothingOutside() {
        noClasses().that().resideInAPackage("..domain..")
                .should().dependOnClassesThat()
                .resideInAnyPackage(
                        "..application..",
                        "..adapter..",
                        "..config..",
                        "org.springframework..",
                        "jakarta.persistence..",
                        "com.fasterxml..",
                        "tools.jackson..")
                .allowEmptyShould(true)
                .check(classes);
    }

    @Test
    void applicationDoesNotDependOnAdapters() {
        noClasses().that().resideInAPackage("..application..")
                .should().dependOnClassesThat()
                .resideInAnyPackage("..adapter..", "..config..", "jakarta.persistence..")
                .allowEmptyShould(true)
                .check(classes);
    }

    @Test
    void webControllersDoNotDependOnPersistence() {
        noClasses().that().resideInAPackage("..adapter.in.web..")
                .should().dependOnClassesThat()
                .resideInAPackage("..adapter.out.persistence..")
                .allowEmptyShould(true)
                .check(classes);
    }
}
