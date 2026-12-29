// Minimal stubs allowing KeePassLib.Tests to compile and directly test
// Kp2aBusinessLogic's DeleteRunnable against the real PwDatabase/PwDeletedObject.

using System;
using System.Collections.Generic;
using KeePassLib;
using KeePassLib.Interfaces;
using KeePassLib.Serialization;

namespace Android.App
{
}

namespace Android.Content
{
  public class Context
  {
  }

  public class DialogClickEventArgs : EventArgs
  {
  }
}

namespace Android.Util
{
  public static class Log
  {
    public static void Debug(string tag, string message)
    {
    }
  }
}

namespace keepass2android
{
  public interface IKp2aStatusLogger
  {
    void UpdateMessage(UiStringKey key);
  }

  internal sealed class Kp2aNullStatusLogger : IKp2aStatusLogger
  {
    public void UpdateMessage(UiStringKey key)
    {
    }
  }

  public class OnOperationFinishedHandler
  {
    public bool Success { get; protected set; }
    public string Message { get; protected set; }

    public virtual void SetResult(bool success, string message = null)
    {
      Success = success;
      Message = message;
    }

    public virtual void Run()
    {
    }
  }

  public class ActionOnOperationFinished : OnOperationFinishedHandler
  {
    private readonly Action<bool, string, Android.Content.Context> _action;
    private readonly OnOperationFinishedHandler _next;

    public ActionOnOperationFinished(
        IKp2aApp app,
        Action<bool, string, Android.Content.Context> action,
        OnOperationFinishedHandler next = null)
    {
      _action = action;
      _next = next;
    }

    public override void Run()
    {
      _action?.Invoke(Success, Message, null);
      if (_next != null)
      {
        _next.SetResult(Success, Message);
        _next.Run();
      }
    }
  }

  public abstract class OperationWithFinishHandler
  {
    protected OnOperationFinishedHandler _operationFinishedHandler;
    public IKp2aStatusLogger StatusLogger = new Kp2aNullStatusLogger();

    protected OperationWithFinishHandler(IKp2aApp app, OnOperationFinishedHandler handler)
    {
      _operationFinishedHandler = handler;
    }

    public OnOperationFinishedHandler operationFinishedHandler
    {
      get => _operationFinishedHandler;
      set => _operationFinishedHandler = value;
    }

    protected void Finish(bool result, string message = null)
    {
      if (_operationFinishedHandler != null)
      {
        _operationFinishedHandler.SetResult(result, message);
        _operationFinishedHandler.Run();
      }
    }

    public virtual IEnumerable<IOConnectionInfo> TargetDatabaseIocs => Array.Empty<IOConnectionInfo>();
    public virtual bool RunsSaveInBackground => false;
    public virtual void RunInBackgroundSave(IKp2aApp app) => Run();
    public abstract void Run();
  }

  public interface IFileStorage
  {
    string GetDisplayName(IOConnectionInfo ioc);
  }

  public interface IKp2aApp
  {
    string GetResourceString(UiStringKey key);
    IFileStorage GetFileStorage(IOConnectionInfo ioc);
    void AskYesNoCancel(
        UiStringKey title,
        UiStringKey message,
        EventHandler<Android.Content.DialogClickEventArgs> yes,
        EventHandler<Android.Content.DialogClickEventArgs> no,
        EventHandler<Android.Content.DialogClickEventArgs> cancel,
        string messageSuffix);
    IEnumerable<Database> OpenDatabases { get; }
    HashSet<PwGroup> DirtyGroups { get; }
    void ScheduleBackgroundSave(Database db, bool showIoc);
    void Lock(bool allowQuickUnlock, bool lockWasTriggeredByTimeout);
    bool SyncInBackgroundPreference { get; }
    Database TryFindDatabaseForElement(IStructureItem element);
    Database FindDatabaseForElement(IStructureItem element);
    System.Threading.ReaderWriterLockSlim DatabasesBackgroundModificationLock { get; }
    object LiveDatabaseEditLock { get; }
  }

  public class Database
  {
    public PwDatabase KpDatabase;
    public PwGroup Root;
    public IOConnectionInfo Ioc;
    public Dictionary<PwUuid, PwGroup> GroupsById = new Dictionary<PwUuid, PwGroup>();
    public Dictionary<PwUuid, PwEntry> EntriesById = new Dictionary<PwUuid, PwEntry>();
    public HashSet<IStructureItem> Elements = new HashSet<IStructureItem>();
    public bool CanSaveInBackground { get; set; }
    public bool CanWrite { get; set; } = true;
  }

  public class BlockingOperationStarter
  {
    public BlockingOperationStarter(IKp2aApp app, OperationWithFinishHandler op)
    {
    }

    public void Run()
    {
    }
  }

  public class SaveDb
  {
    private readonly OnOperationFinishedHandler _handler;

    public SaveDb(IKp2aApp app, Database db, OnOperationFinishedHandler handler, bool dontSave, object unused)
    {
      _handler = handler;
    }

    public bool ShowDatabaseIocInStatus { get; set; }
    public bool SyncInBackground { get; set; }
    public void SetStatusLogger(IKp2aStatusLogger logger) { }
    public void Run()
    {
      if (_handler != null)
      {
        _handler.SetResult(true);
        _handler.Run();
      }
    }
  }
}
