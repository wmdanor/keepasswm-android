using System;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using KeePassLib.KeepasswmCore;
using Xunit;

namespace KeePassLibTests
{
  public class KeepasswmCoreFfiTests
  {
    [Fact]
    public void Version_ReturnsExpectedMetadataAndOperations()
    {
      KeepasswmCoreVersionInfo info = KeepasswmCoreClient.GetVersion();

      Assert.Equal("0.1.0", info.Version);
      Assert.Equal(1u, info.Abi);
      KeepasswmCoreOperationInfo pingOp = Assert.Single(
          info.Operations,
          op => string.Equals(op.Op, KeepasswmCoreClient.CorePingOp, StringComparison.Ordinal));
      Assert.Contains(1u, pingOp.Rules);

      KeepasswmCoreOperationInfo mergeOp = Assert.Single(
          info.Operations,
          op => string.Equals(op.Op, KeepasswmCoreClient.MergePlanOp, StringComparison.Ordinal));
      Assert.Equal(new[] { 1u }, mergeOp.Rules);

      foreach (string syncOpName in new[]
      {
        KeepasswmCoreClient.SyncEncodeClientRequestOp,
        KeepasswmCoreClient.SyncDecodeServerPayloadOp,
        KeepasswmCoreClient.SyncDecodeServerFrameOp,
        KeepasswmCoreClient.SyncValidateVaultNameOp,
        KeepasswmCoreClient.SyncValidateKdbxHeaderOp,
      })
      {
        KeepasswmCoreOperationInfo syncOp = Assert.Single(
            info.Operations,
            op => string.Equals(op.Op, syncOpName, StringComparison.Ordinal));
        Assert.Equal(new[] { 1u }, syncOp.Rules);
      }
    }

    [Theory]
    [InlineData("")]
    [InlineData("hello keepasswm")]
    [InlineData("unicode-✓-🔐-日本語")]
    public void Ping_RoundTripsMessage(string message)
    {
      string echoed = KeepasswmCoreClient.Ping(message);
      Assert.Equal(message, echoed);
    }

    [Fact]
    public void Ping_AcceptsExactMaxLengthAndRejectsOverMaxLength()
    {
      string maxMsg = new string('a', 1024);
      Assert.Equal(maxMsg, KeepasswmCoreClient.Ping(maxMsg));

      string tooLong = new string('a', 1025);
      KeepasswmCoreException ex = Assert.Throws<KeepasswmCoreException>(() => KeepasswmCoreClient.Ping(tooLong));
      Assert.Equal(KeepasswmCoreStatus.BadInput, ex.Status);
      Assert.DoesNotContain(tooLong, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Ping_RejectsNullMessage()
    {
      Assert.Throws<ArgumentNullException>(() => KeepasswmCoreClient.Ping(null!));
    }

    [Fact]
    public void VerifyAndGetBanner_ReturnsExpectedBanner()
    {
      string banner = KeepasswmCoreClient.VerifyAndGetBanner();
      Assert.Equal("core 0.1.0 (abi 1)", banner);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("{}")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("[\"core.ping\",1,{\"message\":\"hi\"}]")]
    [InlineData("{\"op\":\"core.ping\",\"rules\":1,\"input\":[\"hi\"]}")]
    [InlineData("{\"op\":\"core.ping\",\"rules\":1,\"input\":{\"message\":\"hi\"},\"extra\":true}")]
    [InlineData("{\"op\":\"core.ping\",\"rules\":1,\"input\":{\"message\":\"hi\",\"extra\":1}}")]
    [InlineData("{\"op\":\"core.ping\",\"rules\":1,\"input\":{\"message\":123}}")]
    [InlineData("{\"op\":\"core.ping\",\"rules\":1,\"input\":{}}")]
    [InlineData("{\"op\":\"core.ping\",\"rules\":1,\"input\":{\"message\":\"hi\"}} trailing")]
    public void CallRaw_RejectsMalformedOrInvalidJsonWithBadInput(string rawRequest)
    {
      byte[] bytes = Encoding.UTF8.GetBytes(rawRequest);
      KeepasswmCoreStatus status = KeepasswmCoreClient.TryCallRaw(bytes, out byte[]? response);

      Assert.Equal(KeepasswmCoreStatus.BadInput, status);
      Assert.Null(response);
    }

    [Fact]
    public void CallRaw_RejectsInvalidUtf8AndOversizedAndNullPointers()
    {
      byte[] invalidUtf8 = new byte[] { 0xFF, 0xFE, 0xFD };
      Assert.Equal(KeepasswmCoreStatus.BadInput, KeepasswmCoreClient.TryCallRaw(invalidUtf8, out byte[]? resp1));
      Assert.Null(resp1);

      Assert.Equal(KeepasswmCoreStatus.BadInput, KeepasswmCoreClient.TryCallRawPointer(IntPtr.Zero, 10, out byte[]? resp2));
      Assert.Null(resp2);

      byte[] dummy = Encoding.UTF8.GetBytes("{}");
      unsafe
      {
        fixed (byte* p = dummy)
        {
          Assert.Equal(
              KeepasswmCoreStatus.BadInput,
              KeepasswmCoreClient.TryCallRawPointer((IntPtr)p, (nuint)KeepasswmCoreNative.MaxInputBytes + 1, out byte[]? resp3));
          Assert.Null(resp3);
        }
      }
    }

    [Theory]
    [InlineData("{\"op\":\"unknown.op\",\"rules\":1,\"input\":{}}")]
    [InlineData("{\"op\":\"core.ping\",\"rules\":0,\"input\":{\"message\":\"hi\"}}")]
    [InlineData("{\"op\":\"core.ping\",\"rules\":2,\"input\":{\"message\":\"hi\"}}")]
    [InlineData("{\"op\":\"merge.plan\",\"rules\":0,\"input\":{}}")]
    [InlineData("{\"op\":\"merge.plan\",\"rules\":2,\"input\":{}}")]
    public void CallRaw_RejectsUnknownOpOrUnsupportedRulesVersion(string rawRequest)
    {
      byte[] bytes = Encoding.UTF8.GetBytes(rawRequest);
      KeepasswmCoreStatus status = KeepasswmCoreClient.TryCallRaw(bytes, out byte[]? response);

      Assert.Equal(KeepasswmCoreStatus.UnknownOp, status);
      Assert.Null(response);
    }

    [Fact]
    public void FreeRaw_HandlesNullZeroNoOpAndRejectsNullNonZero()
    {
      Assert.Equal(KeepasswmCoreStatus.Ok, KeepasswmCoreClient.FreeRaw(IntPtr.Zero, 0));
      Assert.Equal(KeepasswmCoreStatus.BadInput, KeepasswmCoreClient.FreeRaw(IntPtr.Zero, 1));
    }

    [Fact]
    public async Task Calls_AreThreadSafeUnderConcurrentLoad()
    {
      Task[] tasks = Enumerable.Range(0, 8).Select(i => Task.Run(() =>
      {
        for (int iter = 0; iter < 50; iter++)
        {
          string msg = $"t{i}-i{iter}";
          Assert.Equal(msg, KeepasswmCoreClient.Ping(msg));
        }
      })).ToArray();

      await Task.WhenAll(tasks);
    }
  }
}
