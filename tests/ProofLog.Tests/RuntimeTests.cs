using Xunit;

namespace ProofLog.Tests;

public class RuntimeTests
{
    // The test project rolls forward, so a machine without .NET 8 can still run the net8.0 suite on a newer
    // runtime. CI installs .NET 8, and there a silent roll-forward would mean .NET 8 is no longer tested.
    [Fact]
    public void In_ci_each_suite_runs_on_the_runtime_it_targets()
    {
        if (Environment.GetEnvironmentVariable("CI") is null) return;

#if NET10_0
        Assert.Equal(10, Environment.Version.Major);
#else
        Assert.Equal(8, Environment.Version.Major);
#endif
    }
}
